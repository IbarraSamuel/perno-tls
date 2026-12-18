"""Versioned OpenSSL 3.x dynamic loader, verified ABI constants, and cached C-ABI bindings.

Zero C macros are invoked: all `SSL_CTX_ctrl`, `SSL_CTX_callback_ctrl`, `SSL_ctrl`,
and `BIO_ctrl` calls go through the exported OpenSSL 3.x C symbols with verified
numeric opcodes. Every OpenSSL symbol is resolved once during `OpenSslLib.__init__`
and cached as a typed `thin abi("C")` function pointer (zero hot-path `dlsym`).

Each wrapper method pins `self` across the C ABI call so Mojo's ASAP
destruction cannot destroy `OpenSslLib` (or `dlclose()` its handles) between
loading the function pointer and the C call returning.
"""

from std.atomic import Atomic
from std.collections.string.string_span import _get_kgen_string
from std.ffi import (
    CStringSpan,
    OwnedDLHandle,
    RTLD,
    c_char,
    c_int,
    c_long,
    c_size_t,
    c_uint,
    c_ulong,
)
from std.memory import (
    ImmOpaquePointer,
    ImmPointer,
    MutOpaquePointer,
    MutPointer,
    Pointer,
)
from std.os import getenv
from std.os.path import exists
from std.sys import CompilationTarget, align_of, argv, inlined_assembly, size_of

from perno_tls.error import (
    TlsError,
    drain_openssl_error_queue,
    format_openssl_error_string,
)


# ===-----------------------------------------------------------------------===#
# C-ABI Pointer Aliases
# ===-----------------------------------------------------------------------===#

comptime Opaque = MutOpaquePointer[MutUntrackedOrigin]
comptime ImmOpaque = ImmOpaquePointer[ImmUntrackedOrigin]
comptime OpaqueOpt = Optional[Opaque]
comptime ImmOpaqueOpt = Optional[ImmOpaque]
comptime CStr = CStringSpan[ImmUntrackedOrigin]
comptime CStrOpt = Optional[CStr]
comptime BytePtr = MutPointer[UInt8, MutUntrackedOrigin]
comptime ImmBytePtr = ImmPointer[UInt8, ImmUntrackedOrigin]
comptime CharPtr = MutPointer[c_char, MutUntrackedOrigin]


# ===-----------------------------------------------------------------------===#
# Versioned OpenSSL 3.x SONAMEs
# ===-----------------------------------------------------------------------===#

comptime CRYPTO_SONAME: StaticString = (
    "libcrypto.3.dylib" if CompilationTarget.is_macos() else "libcrypto.so.3"
)
comptime SSL_SONAME: StaticString = (
    "libssl.3.dylib" if CompilationTarget.is_macos() else "libssl.so.3"
)


# ===-----------------------------------------------------------------------===#
# Verified OpenSSL 3.x Numeric Constants (from OpenSSL 3.6.5 headers)
# ===-----------------------------------------------------------------------===#

# Protocol versions (prov_ssl.h)
comptime TLS1_2_VERSION: c_long = 0x0303
comptime TLS1_3_VERSION: c_long = 0x0304

# SSL_CTX_ctrl / SSL_ctrl opcodes (ssl.h)
comptime SSL_CTRL_EXTRA_CHAIN_CERT: c_int = 14
comptime SSL_CTRL_MODE: c_int = 33
comptime SSL_CTRL_SET_SESS_CACHE_SIZE: c_int = 42
comptime SSL_CTRL_SET_SESS_CACHE_MODE: c_int = 44
comptime SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53
comptime SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54
comptime SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55
comptime SSL_CTRL_SET_TLSEXT_TICKET_KEYS: c_int = 59
comptime SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB: c_int = 63
comptime SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 64
comptime SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP: c_int = 71
comptime SSL_CTRL_CLEAR_MODE: c_int = 78
comptime SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123
comptime SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124
comptime SSL_CTRL_GET_MIN_PROTO_VERSION: c_int = 130
comptime SSL_CTRL_GET_MAX_PROTO_VERSION: c_int = 131

# BIO_ctrl opcodes (bio.h)
comptime BIO_CTRL_INFO: c_int = 3
comptime BIO_CTRL_FLUSH: c_int = 11
comptime BIO_C_SET_WRITE_BUF_SIZE: c_int = 136
comptime BIO_C_SHUTDOWN_WR: c_int = 142

# SSL_MODE_* (ssl.h)
comptime SSL_MODE_ENABLE_PARTIAL_WRITE: c_long = 0x01
comptime SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: c_long = 0x02
comptime SSL_MODE_RELEASE_BUFFERS: c_long = 0x10

# SSL_OP_* (ssl.h)
comptime SSL_OP_IGNORE_UNEXPECTED_EOF: UInt64 = UInt64(1) << 7
comptime SSL_OP_NO_TICKET: UInt64 = UInt64(1) << 14
comptime SSL_OP_NO_COMPRESSION: UInt64 = UInt64(1) << 17
comptime SSL_OP_CIPHER_SERVER_PREFERENCE: UInt64 = UInt64(1) << 22
comptime SSL_OP_NO_RENEGOTIATION: UInt64 = UInt64(1) << 30

# SSL_VERIFY_* (ssl.h)
comptime SSL_VERIFY_NONE: c_int = 0x00
comptime SSL_VERIFY_PEER: c_int = 0x01
comptime SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02
comptime SSL_VERIFY_CLIENT_ONCE: c_int = 0x04

# SSL_ERROR_* (ssl.h)
comptime SSL_ERROR_NONE: c_int = 0
comptime SSL_ERROR_SSL: c_int = 1
comptime SSL_ERROR_WANT_READ: c_int = 2
comptime SSL_ERROR_WANT_WRITE: c_int = 3
comptime SSL_ERROR_SYSCALL: c_int = 5
comptime SSL_ERROR_ZERO_RETURN: c_int = 6

# SSL_SESS_CACHE_* (ssl.h)
comptime SSL_SESS_CACHE_OFF: c_long = 0x0000
comptime SSL_SESS_CACHE_CLIENT: c_long = 0x0001
comptime SSL_SESS_CACHE_SERVER: c_long = 0x0002
comptime SSL_SESS_CACHE_NO_INTERNAL_LOOKUP: c_long = 0x0100
comptime SSL_SESS_CACHE_NO_INTERNAL_STORE: c_long = 0x0200

# SSL_TLSEXT_ERR_* / TLS1_AD_* / TLSEXT_NAMETYPE_* (tls1.h, ssl.h)
comptime SSL_TLSEXT_ERR_OK: c_int = 0
comptime SSL_TLSEXT_ERR_ALERT_WARNING: c_int = 1
comptime SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2
comptime SSL_TLSEXT_ERR_NOACK: c_int = 3
comptime TLSEXT_NAMETYPE_host_name: c_int = 0
comptime SSL_AD_UNRECOGNIZED_NAME: c_int = 112

# X509_NAME_print_ex flags (x509.h / asn1.h)
comptime XN_FLAG_RFC2253: c_ulong = 0x1110317

# Maximum positive 32-bit C `int` length for OpenSSL `c_int` buffer APIs
comptime OPENSSL_C_INT_MAX: Int = 2_147_483_647

# Shutdown / KeyUpdate / X509 check flags / ex_data class indices
comptime SSL_SENT_SHUTDOWN: c_int = 1
comptime SSL_RECEIVED_SHUTDOWN: c_int = 2
comptime SSL_KEY_UPDATE_NOT_REQUESTED: c_int = 0
comptime SSL_KEY_UPDATE_REQUESTED: c_int = 1
comptime X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS: c_uint = 0x04
comptime CRYPTO_EX_INDEX_SSL: c_int = 0
comptime CRYPTO_EX_INDEX_SSL_CTX: c_int = 1

# OSSL_PARAM data types (core.h)
comptime OSSL_PARAM_END: c_uint = 0
comptime OSSL_PARAM_INTEGER: c_uint = 1
comptime OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2
comptime OSSL_PARAM_REAL: c_uint = 3
comptime OSSL_PARAM_UTF8_STRING: c_uint = 4
comptime OSSL_PARAM_OCTET_STRING: c_uint = 5
comptime OSSL_PARAM_UTF8_PTR: c_uint = 6
comptime OSSL_PARAM_OCTET_PTR: c_uint = 7


@fieldwise_init
struct OsslParam(Copyable, Defaultable, Movable):
    """C-ABI mirror of OpenSSL 3.x `OSSL_PARAM` (`struct ossl_param_st`)."""

    var key: CStrOpt
    var data_type: c_uint
    var data: OpaqueOpt
    var data_size: c_size_t
    var return_size: c_size_t

    @inline(.always)
    def __init__(out self):
        self.key = None
        self.data_type = OSSL_PARAM_END
        self.data = None
        self.data_size = 0
        self.return_size = 0


def verify_openssl_abi() raises:
    """Validates C-ABI struct sizes/alignments and constant invariants."""
    comptime assert size_of[OsslParam]() == 40
    comptime assert align_of[OsslParam]() == 8


# ===-----------------------------------------------------------------------===#
# Process-Wide Atomic Ex-Data Index Slots (zero-initialized BSS, LD-5 safe)
# ===-----------------------------------------------------------------------===#

comptime _ZERO_U64: UInt64 = 0


@inline(.always)
def _pin_lib(ref lib: OpenSslLib):
    """Prevents ASAP destruction of `OpenSslLib` across indirect C-ABI calls."""
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](Pointer(to=lib).unsafe_bitcast[NoneType]())


@inline(.never)
def _ex_init_lock_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_ex_init_lock"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _ssl_ctx_ex_idx_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    """Stores `(ssl_ctx_ex_idx + 1)` so `0` denotes uninitialized."""
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_ssl_ctx_ex_idx"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _ssl_ex_idx_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    """Stores `(ssl_ex_idx + 1)` so `0` denotes uninitialized."""
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_ssl_ex_idx"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.always)
def ssl_ctx_ex_index_cached() -> c_int:
    """Returns the process-wide `CRYPTO_EX_INDEX_SSL_CTX` index, or `-1`."""
    var enc = _ssl_ctx_ex_idx_slot()[].load[ordering=.acquire]()
    if enc == 0:
        return -1
    return c_int(enc - 1)


@inline(.always)
def ssl_ex_index_cached() -> c_int:
    """Returns the process-wide `CRYPTO_EX_INDEX_SSL` index, or `-1`."""
    var enc = _ssl_ex_idx_slot()[].load[ordering=.acquire]()
    if enc == 0:
        return -1
    return c_int(enc - 1)


# ===-----------------------------------------------------------------------===#
# SONAME Path Resolution & Symbol Caching Helpers
# ===-----------------------------------------------------------------------===#


def _exe_relative_lib_path(soname: StaticString) -> Optional[String]:
    var args = argv()
    if len(args) == 0:
        return None
    var exe = String(args[0])
    var bytes = exe.as_bytes()
    var last_slash = -1
    var i = len(bytes) - 1
    while i >= 0:
        if bytes[i] == UInt8(ord("/")):
            last_slash = i
            break
        i -= 1
    if last_slash < 0:
        return None
    var dir_part = StringSpan(unsafe_from_utf8=bytes[0:last_slash])
    var candidate = String(dir_part) + "/../lib/" + String(soname)
    if exists(candidate):
        return candidate^
    return None


def resolve_openssl_library_path(soname: StaticString) -> String:
    """Resolves a versioned OpenSSL 3.x SONAME via:
    1. `$CONDA_PREFIX/lib/<soname>`
    2. `<exe_dir>/../lib/<soname>`
    3. Bare `<soname>`
    """
    var conda_prefix = getenv("CONDA_PREFIX", "")
    if conda_prefix.byte_length() > 0:
        var conda_candidate = conda_prefix + "/lib/" + String(soname)
        if exists(conda_candidate):
            return conda_candidate^
    if case .some(var rel_path) = _exe_relative_lib_path(soname):
        return rel_path^
    return String(soname)


def _open_dl_with_search(
    soname: StaticString, flags: Int
) raises TlsError -> OwnedDLHandle:
    var primary = resolve_openssl_library_path(soname)
    try:
        return OwnedDLHandle(primary, flags)
    except:
        if primary != String(soname):
            try:
                return OwnedDLHandle(String(soname), flags)
            except:
                raise TlsError.BACKEND_UNAVAILABLE
        raise TlsError.BACKEND_UNAVAILABLE


def _resolve_sym[
    FnType: TrivialRegisterPassable
](ref dl: OwnedDLHandle, name: StringSpan) raises TlsError -> FnType:
    guard case .some(ptr) = dl.get_symbol[NoneType](name) else:
        raise TlsError.BACKEND_UNAVAILABLE
    return Pointer(to=ptr).unsafe_bitcast[FnType]()[]


# ===-----------------------------------------------------------------------===#
# C-ABI Function Pointer Type Aliases
# ===-----------------------------------------------------------------------===#

comptime FnOpensslVersionMajor = def() thin abi("C") -> c_uint
comptime FnOpensslInitSsl = def(UInt64, OpaqueOpt) thin abi("C") -> c_int
comptime FnOsslLibCtxNew = def() thin abi("C") -> OpaqueOpt
comptime FnOsslLibCtxFree = def(Opaque) thin abi("C") -> None

comptime FnTlsMethod = def() thin abi("C") -> OpaqueOpt
comptime FnSslCtxNewEx = def(Opaque, CStrOpt, Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslCtxFree = def(Opaque) thin abi("C") -> None
comptime FnSslCtxUpRef = def(Opaque) thin abi("C") -> c_int
comptime FnSslCtxCtrl = def(Opaque, c_int, c_long, OpaqueOpt) thin abi(
    "C"
) -> c_long
comptime FnSslCtxCallbackCtrl = def(Opaque, c_int, OpaqueOpt) thin abi(
    "C"
) -> c_long
comptime FnSslCtrl = def(Opaque, c_int, c_long, OpaqueOpt) thin abi(
    "C"
) -> c_long
comptime FnSslCtxSetOptions = def(Opaque, UInt64) thin abi("C") -> UInt64
comptime FnSslCtxClearOptions = def(Opaque, UInt64) thin abi("C") -> UInt64
comptime FnSslSetOptions = def(Opaque, UInt64) thin abi("C") -> UInt64
comptime FnSslCtxSetStr = def(Opaque, CStr) thin abi("C") -> c_int
comptime FnSslCtxUnaryInt = def(Opaque) thin abi("C") -> c_int
comptime FnSslCtxSetVerify = def(Opaque, c_int, OpaqueOpt) thin abi("C") -> None
comptime FnSslCtxGetPtr = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslCtxUseObj = def(Opaque, Opaque) thin abi("C") -> c_int
comptime FnSslSetAlpnProtos = def(Opaque, ImmBytePtr, c_uint) thin abi(
    "C"
) -> c_int
comptime FnSslCtxSetAlpnSelectCb = def(Opaque, OpaqueOpt, OpaqueOpt) thin abi(
    "C"
) -> None
comptime FnSslGet0AlpnSelected = def(
    Opaque,
    MutPointer[ImmBytePtr, MutUntrackedOrigin],
    MutPointer[c_uint, MutUntrackedOrigin],
) thin abi("C") -> None
comptime FnSslCtxSetTicketKeyEvpCb = def(Opaque, OpaqueOpt) thin abi(
    "C"
) -> c_int
comptime FnSslCtxSetCallbackOpt = def(Opaque, OpaqueOpt) thin abi("C") -> None
comptime FnSslCtxSetTimeout = def(Opaque, c_long) thin abi("C") -> c_long
comptime FnSslSetExData = def(Opaque, c_int, OpaqueOpt) thin abi("C") -> c_int
comptime FnSslGetExData = def(Opaque, c_int) thin abi("C") -> OpaqueOpt
comptime FnCryptoGetExNewIndex = def(
    c_int, c_long, OpaqueOpt, OpaqueOpt, OpaqueOpt, OpaqueOpt
) thin abi("C") -> c_int

comptime FnSslGetSslCtx = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslGet0Param = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslNew = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslFree = def(Opaque) thin abi("C") -> None
comptime FnSslSetSslCtx = def(Opaque, Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslSetBio = def(Opaque, Opaque, Opaque) thin abi("C") -> None
comptime FnSslVoid = def(Opaque) thin abi("C") -> None
comptime FnSslUnaryInt = def(Opaque) thin abi("C") -> c_int
comptime FnSslRead = def(Opaque, Opaque, c_int) thin abi("C") -> c_int
comptime FnSslWrite = def(Opaque, ImmOpaque, c_int) thin abi("C") -> c_int
comptime FnSslGetError = def(Opaque, c_int) thin abi("C") -> c_int
comptime FnSslGetVerifyResult = def(Opaque) thin abi("C") -> c_long
comptime FnSslGet1PeerCertificate = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslGetPeerCertChain = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslGet0VerifiedChain = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslGetServername = def(Opaque, c_int) thin abi("C") -> CStrOpt
comptime FnSslGet1Session = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslSetSession = def(Opaque, Opaque) thin abi("C") -> c_int
comptime FnSslSessionUpRef = def(Opaque) thin abi("C") -> c_int
comptime FnSslSessionFree = def(Opaque) thin abi("C") -> None
comptime FnSslGetCurrentCipher = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnSslCipherGetName = def(Opaque) thin abi("C") -> CStrOpt
comptime FnSslKeyUpdate = def(Opaque, c_int) thin abi("C") -> c_int
comptime FnSslSetShutdown = def(Opaque, c_int) thin abi("C") -> None

comptime FnBioNewBioPair = def(
    MutPointer[OpaqueOpt, MutUntrackedOrigin],
    c_size_t,
    MutPointer[OpaqueOpt, MutUntrackedOrigin],
    c_size_t,
) thin abi("C") -> c_int
comptime FnBioSMem = def() thin abi("C") -> OpaqueOpt
comptime FnBioNew = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnBioNewMemBuf = def(ImmOpaque, c_int) thin abi("C") -> OpaqueOpt
comptime FnBioFree = def(Opaque) thin abi("C") -> c_int
comptime FnBioCtrl = def(Opaque, c_int, c_long, OpaqueOpt) thin abi(
    "C"
) -> c_long
comptime FnBioNrw0 = def(
    Opaque, MutPointer[Optional[BytePtr], MutUntrackedOrigin]
) thin abi("C") -> c_int
comptime FnBioNrw = def(
    Opaque, MutPointer[Optional[BytePtr], MutUntrackedOrigin], c_int
) thin abi("C") -> c_int
comptime FnBioSize = def(Opaque) thin abi("C") -> c_size_t

comptime FnX509VerifyParamSetTime = def(Opaque, Int64) thin abi("C") -> None
comptime FnX509VerifyParamSet1Host = def(Opaque, CStr, c_size_t) thin abi(
    "C"
) -> c_int
comptime FnX509VerifyParamSet1IpAsc = def(Opaque, CStr) thin abi("C") -> c_int
comptime FnX509VerifyParamSetHostflags = def(Opaque, c_uint) thin abi(
    "C"
) -> None
comptime FnX509StoreAddCert = def(Opaque, Opaque) thin abi("C") -> c_int
comptime FnX509StoreGet0Objects = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnOpensslSkNum = def(Opaque) thin abi("C") -> c_int
comptime FnOpensslSkValue = def(Opaque, c_int) thin abi("C") -> OpaqueOpt
comptime FnX509ObjectGet0X509 = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnX509CheckPurpose = def(Opaque, c_int, c_int) thin abi("C") -> c_int
comptime FnX509NameHash = def(Opaque) thin abi("C") -> c_ulong
comptime FnX509Free = def(Opaque) thin abi("C") -> None
comptime FnX509UpRef = def(Opaque) thin abi("C") -> c_int
comptime FnI2dX509 = def(
    Opaque, MutPointer[Optional[BytePtr], MutUntrackedOrigin]
) thin abi("C") -> c_int
comptime FnI2dSslSession = def(
    Opaque, Optional[MutPointer[Optional[BytePtr], MutUntrackedOrigin]]
) thin abi("C") -> c_int
comptime FnD2iObj = def(
    OpaqueOpt, MutPointer[ImmBytePtr, MutUntrackedOrigin], c_long
) thin abi("C") -> OpaqueOpt
comptime FnD2iAutoPrivateKeyEx = def(
    OpaqueOpt,
    MutPointer[ImmBytePtr, MutUntrackedOrigin],
    c_long,
    Opaque,
    CStrOpt,
) thin abi("C") -> OpaqueOpt
comptime FnX509GetName = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnX509NameOneline = def(Opaque, Optional[CharPtr], c_int) thin abi(
    "C"
) -> CStrOpt
comptime FnX509NamePrintEx = def(Opaque, Opaque, c_int, c_ulong) thin abi(
    "C"
) -> c_int
comptime FnPemReadBio = def(Opaque, OpaqueOpt, OpaqueOpt, OpaqueOpt) thin abi(
    "C"
) -> OpaqueOpt
comptime FnPemReadBioEx = def(
    Opaque, OpaqueOpt, OpaqueOpt, OpaqueOpt, Opaque, CStrOpt
) thin abi("C") -> OpaqueOpt
comptime FnEvpPkeyFree = def(Opaque) thin abi("C") -> None
comptime FnEvpPkeyUpRef = def(Opaque) thin abi("C") -> c_int

comptime FnEvpAes256Cbc = def() thin abi("C") -> OpaqueOpt
comptime FnEvpCipherCtxNew = def() thin abi("C") -> OpaqueOpt
comptime FnEvpCipherCtxFree = def(Opaque) thin abi("C") -> None
comptime FnEvpCipherInitEx = def(
    Opaque,
    OpaqueOpt,
    OpaqueOpt,
    Optional[ImmBytePtr],
    Optional[ImmBytePtr],
) thin abi("C") -> c_int
comptime FnEvpCipherUpdate = def(
    Opaque, BytePtr, MutPointer[c_int, MutUntrackedOrigin], ImmBytePtr, c_int
) thin abi("C") -> c_int
comptime FnEvpCipherFinalEx = def(
    Opaque, BytePtr, MutPointer[c_int, MutUntrackedOrigin]
) thin abi("C") -> c_int
comptime FnEvpMacFetch = def(Opaque, CStr, CStrOpt) thin abi("C") -> OpaqueOpt
comptime FnEvpMacFree = def(Opaque) thin abi("C") -> None
comptime FnEvpMacCtxNew = def(Opaque) thin abi("C") -> OpaqueOpt
comptime FnEvpMacCtxFree = def(Opaque) thin abi("C") -> None
comptime FnEvpMacInit = def(
    Opaque,
    Optional[ImmBytePtr],
    c_size_t,
    Optional[ImmPointer[OsslParam, ImmUntrackedOrigin]],
) thin abi("C") -> c_int
comptime FnEvpMacUpdate = def(Opaque, ImmBytePtr, c_size_t) thin abi(
    "C"
) -> c_int
comptime FnEvpMacFinal = def(
    Opaque,
    Optional[BytePtr],
    MutPointer[c_size_t, MutUntrackedOrigin],
    c_size_t,
) thin abi("C") -> c_int

comptime FnRandBytesEx = def(Opaque, BytePtr, c_size_t, c_uint) thin abi(
    "C"
) -> c_int
comptime FnErrGetError = def() thin abi("C") -> c_ulong
comptime FnErrClearError = def() thin abi("C") -> None
comptime FnErrErrorStringN = def(c_ulong, CharPtr, c_size_t) thin abi(
    "C"
) -> None
comptime FnCryptoMalloc = def(c_size_t, CStrOpt, c_int) thin abi(
    "C"
) -> OpaqueOpt
comptime FnCryptoFree = def(OpaqueOpt, CStrOpt, c_int) thin abi("C") -> None
comptime FnOpensslCleanse = def(Opaque, c_size_t) thin abi("C") -> None


# ===-----------------------------------------------------------------------===#
# OpenSslLib — Owning Handles, OSSL_LIB_CTX, & Cached Function Pointers
# ===-----------------------------------------------------------------------===#


struct OpenSslLib(Deinitable, Movable):
    """Owns versioned OpenSSL 3.x `OwnedDLHandle`s, an explicit `OSSL_LIB_CTX`,
    and all cached C-ABI function pointers (zero hot-path `dlsym`).
    """

    var _ssl_dl: OwnedDLHandle
    var _crypto_dl: OwnedDLHandle
    var _libctx: OpaqueOpt
    var _ssl_ctx_ex_idx: c_int
    var _ssl_ex_idx: c_int

    # Cached libcrypto function pointers
    var _openssl_version_major: FnOpensslVersionMajor
    var _ossl_lib_ctx_new: FnOsslLibCtxNew
    var _ossl_lib_ctx_free: FnOsslLibCtxFree
    var _crypto_get_ex_new_index: FnCryptoGetExNewIndex
    var _bio_new_bio_pair: FnBioNewBioPair
    var _bio_s_mem: FnBioSMem
    var _bio_new: FnBioNew
    var _bio_new_mem_buf: FnBioNewMemBuf
    var _bio_free: FnBioFree
    var _bio_ctrl: FnBioCtrl
    var _bio_nread0: FnBioNrw0
    var _bio_nread: FnBioNrw
    var _bio_nwrite0: FnBioNrw0
    var _bio_nwrite: FnBioNrw
    var _bio_ctrl_pending: FnBioSize
    var _bio_ctrl_wpending: FnBioSize
    var _bio_ctrl_get_write_guarantee: FnBioSize
    var _bio_ctrl_get_read_request: FnBioSize
    var _x509_verify_param_set_time: FnX509VerifyParamSetTime
    var _x509_verify_param_set1_host: FnX509VerifyParamSet1Host
    var _x509_verify_param_set1_ip_asc: FnX509VerifyParamSet1IpAsc
    var _x509_verify_param_set_hostflags: FnX509VerifyParamSetHostflags
    var _x509_store_add_cert: FnX509StoreAddCert
    var _x509_store_get0_objects: FnX509StoreGet0Objects
    var _openssl_sk_num: FnOpensslSkNum
    var _openssl_sk_value: FnOpensslSkValue
    var _x509_object_get0_x509: FnX509ObjectGet0X509
    var _x509_check_purpose: FnX509CheckPurpose
    var _x509_subject_name_hash: FnX509NameHash
    var _x509_issuer_name_hash: FnX509NameHash
    var _x509_free: FnX509Free
    var _x509_up_ref: FnX509UpRef
    var _i2d_x509: FnI2dX509
    var _d2i_x509: FnD2iObj
    var _d2i_auto_private_key: FnD2iObj
    var _d2i_auto_private_key_ex: FnD2iAutoPrivateKeyEx
    var _x509_get_subject_name: FnX509GetName
    var _x509_get_issuer_name: FnX509GetName
    var _x509_name_oneline: FnX509NameOneline
    var _x509_name_print_ex: FnX509NamePrintEx
    var _pem_read_bio_x509: FnPemReadBio
    var _pem_read_bio_private_key: FnPemReadBio
    var _pem_read_bio_private_key_ex: FnPemReadBioEx
    var _evp_pkey_free: FnEvpPkeyFree
    var _evp_pkey_up_ref: FnEvpPkeyUpRef
    var _evp_aes_256_cbc: FnEvpAes256Cbc
    var _evp_cipher_ctx_new: FnEvpCipherCtxNew
    var _evp_cipher_ctx_free: FnEvpCipherCtxFree
    var _evp_encrypt_init_ex: FnEvpCipherInitEx
    var _evp_encrypt_update: FnEvpCipherUpdate
    var _evp_encrypt_final_ex: FnEvpCipherFinalEx
    var _evp_decrypt_init_ex: FnEvpCipherInitEx
    var _evp_decrypt_update: FnEvpCipherUpdate
    var _evp_decrypt_final_ex: FnEvpCipherFinalEx
    var _evp_mac_fetch: FnEvpMacFetch
    var _evp_mac_free: FnEvpMacFree
    var _evp_mac_ctx_new: FnEvpMacCtxNew
    var _evp_mac_ctx_free: FnEvpMacCtxFree
    var _evp_mac_init: FnEvpMacInit
    var _evp_mac_update: FnEvpMacUpdate
    var _evp_mac_final: FnEvpMacFinal
    var _rand_bytes_ex: FnRandBytesEx
    var _err_get_error: FnErrGetError
    var _err_clear_error: FnErrClearError
    var _err_error_string_n: FnErrErrorStringN
    var _crypto_malloc: FnCryptoMalloc
    var _crypto_free: FnCryptoFree
    var _openssl_cleanse: FnOpensslCleanse

    # Cached libssl function pointers
    var _openssl_init_ssl: FnOpensslInitSsl
    var _tls_method: FnTlsMethod
    var _tls_server_method: FnTlsMethod
    var _tls_client_method: FnTlsMethod
    var _ssl_ctx_new_ex: FnSslCtxNewEx
    var _ssl_ctx_free: FnSslCtxFree
    var _ssl_ctx_up_ref: FnSslCtxUpRef
    var _ssl_ctx_ctrl: FnSslCtxCtrl
    var _ssl_ctx_callback_ctrl: FnSslCtxCallbackCtrl
    var _ssl_ctrl: FnSslCtrl
    var _ssl_ctx_set_options: FnSslCtxSetOptions
    var _ssl_ctx_clear_options: FnSslCtxClearOptions
    var _ssl_set_options: FnSslSetOptions
    var _ssl_ctx_set_cipher_list: FnSslCtxSetStr
    var _ssl_ctx_set_ciphersuites: FnSslCtxSetStr
    var _ssl_ctx_set_default_verify_paths: FnSslCtxUnaryInt
    var _ssl_ctx_load_verify_file: FnSslCtxSetStr
    var _ssl_ctx_load_verify_dir: FnSslCtxSetStr
    var _ssl_ctx_set_verify: FnSslCtxSetVerify
    var _ssl_ctx_get_cert_store: FnSslCtxGetPtr
    var _ssl_ctx_use_certificate: FnSslCtxUseObj
    var _ssl_ctx_use_private_key: FnSslCtxUseObj
    var _ssl_ctx_check_private_key: FnSslCtxUnaryInt
    var _ssl_ctx_set_alpn_protos: FnSslSetAlpnProtos
    var _ssl_set_alpn_protos: FnSslSetAlpnProtos
    var _ssl_ctx_set_alpn_select_cb: FnSslCtxSetAlpnSelectCb
    var _ssl_get0_alpn_selected: FnSslGet0AlpnSelected
    var _ssl_ctx_set_tlsext_ticket_key_evp_cb: FnSslCtxSetTicketKeyEvpCb
    var _ssl_ctx_set_keylog_callback: FnSslCtxSetCallbackOpt
    var _ssl_ctx_set_timeout: FnSslCtxSetTimeout
    var _ssl_ctx_set_ex_data: FnSslSetExData
    var _ssl_ctx_get_ex_data: FnSslGetExData
    var _ssl_set_ex_data: FnSslSetExData
    var _ssl_get_ex_data: FnSslGetExData
    var _ssl_ctx_sess_set_new_cb: FnSslCtxSetCallbackOpt
    var _ssl_ctx_sess_set_remove_cb: FnSslCtxSetCallbackOpt
    var _ssl_get_ssl_ctx: FnSslGetSslCtx
    var _ssl_ctx_get0_param: FnSslGet0Param
    var _ssl_get0_param: FnSslGet0Param
    var _ssl_new: FnSslNew
    var _ssl_free: FnSslFree
    var _ssl_set_ssl_ctx: FnSslSetSslCtx
    var _ssl_set_bio: FnSslSetBio
    var _ssl_set_connect_state: FnSslVoid
    var _ssl_set_accept_state: FnSslVoid
    var _ssl_do_handshake: FnSslUnaryInt
    var _ssl_read: FnSslRead
    var _ssl_write: FnSslWrite
    var _ssl_shutdown: FnSslUnaryInt
    var _ssl_get_error: FnSslGetError
    var _ssl_get_verify_result: FnSslGetVerifyResult
    var _ssl_get1_peer_certificate: FnSslGet1PeerCertificate
    var _ssl_get_peer_cert_chain: FnSslGetPeerCertChain
    var _ssl_get0_verified_chain: FnSslGet0VerifiedChain
    var _ssl_get_servername: FnSslGetServername
    var _ssl_session_reused: FnSslUnaryInt
    var _ssl_get1_session: FnSslGet1Session
    var _ssl_set_session: FnSslSetSession
    var _ssl_session_up_ref: FnSslSessionUpRef
    var _ssl_session_free: FnSslSessionFree
    var _i2d_ssl_session: FnI2dSslSession
    var _d2i_ssl_session: FnD2iObj
    var _ssl_get_current_cipher: FnSslGetCurrentCipher
    var _ssl_cipher_get_name: FnSslCipherGetName
    var _ssl_version: FnSslUnaryInt
    var _ssl_key_update: FnSslKeyUpdate
    var _ssl_set_shutdown: FnSslSetShutdown
    var _ssl_get_shutdown: FnSslUnaryInt

    def __init__(out self) raises TlsError:
        """Loads versioned OpenSSL 3.x libraries, verifies major version == 3,
        caches all C-ABI symbols, allocates an explicit `OSSL_LIB_CTX`, and
        initializes process-wide ex-data indices once.
        """
        var crypto_dl = _open_dl_with_search(
            CRYPTO_SONAME, RTLD.NOW | RTLD.GLOBAL
        )

        var ver_major_fn = _resolve_sym[FnOpensslVersionMajor](
            crypto_dl, "OPENSSL_version_major"
        )
        if ver_major_fn() != 3:
            raise TlsError.BACKEND_UNAVAILABLE

        var ssl_dl = _open_dl_with_search(SSL_SONAME, RTLD.NOW | RTLD.LOCAL)
        var init_ssl_fn = _resolve_sym[FnOpensslInitSsl](
            ssl_dl, "OPENSSL_init_ssl"
        )
        if init_ssl_fn(UInt64(0), None) != 1:
            raise TlsError.BACKEND_UNAVAILABLE

        self._openssl_version_major = ver_major_fn
        self._ossl_lib_ctx_new = _resolve_sym[FnOsslLibCtxNew](
            crypto_dl, "OSSL_LIB_CTX_new"
        )
        self._ossl_lib_ctx_free = _resolve_sym[FnOsslLibCtxFree](
            crypto_dl, "OSSL_LIB_CTX_free"
        )
        self._crypto_get_ex_new_index = _resolve_sym[FnCryptoGetExNewIndex](
            crypto_dl, "CRYPTO_get_ex_new_index"
        )
        self._bio_new_bio_pair = _resolve_sym[FnBioNewBioPair](
            crypto_dl, "BIO_new_bio_pair"
        )
        self._bio_s_mem = _resolve_sym[FnBioSMem](crypto_dl, "BIO_s_mem")
        self._bio_new = _resolve_sym[FnBioNew](crypto_dl, "BIO_new")
        self._bio_new_mem_buf = _resolve_sym[FnBioNewMemBuf](
            crypto_dl, "BIO_new_mem_buf"
        )
        self._bio_free = _resolve_sym[FnBioFree](crypto_dl, "BIO_free")
        self._bio_ctrl = _resolve_sym[FnBioCtrl](crypto_dl, "BIO_ctrl")
        self._bio_nread0 = _resolve_sym[FnBioNrw0](crypto_dl, "BIO_nread0")
        self._bio_nread = _resolve_sym[FnBioNrw](crypto_dl, "BIO_nread")
        self._bio_nwrite0 = _resolve_sym[FnBioNrw0](crypto_dl, "BIO_nwrite0")
        self._bio_nwrite = _resolve_sym[FnBioNrw](crypto_dl, "BIO_nwrite")
        self._bio_ctrl_pending = _resolve_sym[FnBioSize](
            crypto_dl, "BIO_ctrl_pending"
        )
        self._bio_ctrl_wpending = _resolve_sym[FnBioSize](
            crypto_dl, "BIO_ctrl_wpending"
        )
        self._bio_ctrl_get_write_guarantee = _resolve_sym[FnBioSize](
            crypto_dl, "BIO_ctrl_get_write_guarantee"
        )
        self._bio_ctrl_get_read_request = _resolve_sym[FnBioSize](
            crypto_dl, "BIO_ctrl_get_read_request"
        )
        self._x509_verify_param_set_time = _resolve_sym[
            FnX509VerifyParamSetTime
        ](crypto_dl, "X509_VERIFY_PARAM_set_time")
        self._x509_verify_param_set1_host = _resolve_sym[
            FnX509VerifyParamSet1Host
        ](crypto_dl, "X509_VERIFY_PARAM_set1_host")
        self._x509_verify_param_set1_ip_asc = _resolve_sym[
            FnX509VerifyParamSet1IpAsc
        ](crypto_dl, "X509_VERIFY_PARAM_set1_ip_asc")
        self._x509_verify_param_set_hostflags = _resolve_sym[
            FnX509VerifyParamSetHostflags
        ](crypto_dl, "X509_VERIFY_PARAM_set_hostflags")
        self._x509_store_add_cert = _resolve_sym[FnX509StoreAddCert](
            crypto_dl, "X509_STORE_add_cert"
        )
        self._x509_store_get0_objects = _resolve_sym[FnX509StoreGet0Objects](
            crypto_dl, "X509_STORE_get0_objects"
        )
        self._openssl_sk_num = _resolve_sym[FnOpensslSkNum](
            crypto_dl, "OPENSSL_sk_num"
        )
        self._openssl_sk_value = _resolve_sym[FnOpensslSkValue](
            crypto_dl, "OPENSSL_sk_value"
        )
        self._x509_object_get0_x509 = _resolve_sym[FnX509ObjectGet0X509](
            crypto_dl, "X509_OBJECT_get0_X509"
        )
        self._x509_check_purpose = _resolve_sym[FnX509CheckPurpose](
            crypto_dl, "X509_check_purpose"
        )
        self._x509_subject_name_hash = _resolve_sym[FnX509NameHash](
            crypto_dl, "X509_subject_name_hash"
        )
        self._x509_issuer_name_hash = _resolve_sym[FnX509NameHash](
            crypto_dl, "X509_issuer_name_hash"
        )
        self._x509_free = _resolve_sym[FnX509Free](crypto_dl, "X509_free")
        self._x509_up_ref = _resolve_sym[FnX509UpRef](crypto_dl, "X509_up_ref")
        self._i2d_x509 = _resolve_sym[FnI2dX509](crypto_dl, "i2d_X509")
        self._d2i_x509 = _resolve_sym[FnD2iObj](crypto_dl, "d2i_X509")
        self._d2i_auto_private_key = _resolve_sym[FnD2iObj](
            crypto_dl, "d2i_AutoPrivateKey"
        )
        self._d2i_auto_private_key_ex = _resolve_sym[FnD2iAutoPrivateKeyEx](
            crypto_dl, "d2i_AutoPrivateKey_ex"
        )
        self._x509_get_subject_name = _resolve_sym[FnX509GetName](
            crypto_dl, "X509_get_subject_name"
        )
        self._x509_get_issuer_name = _resolve_sym[FnX509GetName](
            crypto_dl, "X509_get_issuer_name"
        )
        self._x509_name_oneline = _resolve_sym[FnX509NameOneline](
            crypto_dl, "X509_NAME_oneline"
        )
        self._x509_name_print_ex = _resolve_sym[FnX509NamePrintEx](
            crypto_dl, "X509_NAME_print_ex"
        )
        self._pem_read_bio_x509 = _resolve_sym[FnPemReadBio](
            crypto_dl, "PEM_read_bio_X509"
        )
        self._pem_read_bio_private_key = _resolve_sym[FnPemReadBio](
            crypto_dl, "PEM_read_bio_PrivateKey"
        )
        self._pem_read_bio_private_key_ex = _resolve_sym[FnPemReadBioEx](
            crypto_dl, "PEM_read_bio_PrivateKey_ex"
        )
        self._evp_pkey_free = _resolve_sym[FnEvpPkeyFree](
            crypto_dl, "EVP_PKEY_free"
        )
        self._evp_pkey_up_ref = _resolve_sym[FnEvpPkeyUpRef](
            crypto_dl, "EVP_PKEY_up_ref"
        )
        self._evp_aes_256_cbc = _resolve_sym[FnEvpAes256Cbc](
            crypto_dl, "EVP_aes_256_cbc"
        )
        self._evp_cipher_ctx_new = _resolve_sym[FnEvpCipherCtxNew](
            crypto_dl, "EVP_CIPHER_CTX_new"
        )
        self._evp_cipher_ctx_free = _resolve_sym[FnEvpCipherCtxFree](
            crypto_dl, "EVP_CIPHER_CTX_free"
        )
        self._evp_encrypt_init_ex = _resolve_sym[FnEvpCipherInitEx](
            crypto_dl, "EVP_EncryptInit_ex"
        )
        self._evp_encrypt_update = _resolve_sym[FnEvpCipherUpdate](
            crypto_dl, "EVP_EncryptUpdate"
        )
        self._evp_encrypt_final_ex = _resolve_sym[FnEvpCipherFinalEx](
            crypto_dl, "EVP_EncryptFinal_ex"
        )
        self._evp_decrypt_init_ex = _resolve_sym[FnEvpCipherInitEx](
            crypto_dl, "EVP_DecryptInit_ex"
        )
        self._evp_decrypt_update = _resolve_sym[FnEvpCipherUpdate](
            crypto_dl, "EVP_DecryptUpdate"
        )
        self._evp_decrypt_final_ex = _resolve_sym[FnEvpCipherFinalEx](
            crypto_dl, "EVP_DecryptFinal_ex"
        )
        self._evp_mac_fetch = _resolve_sym[FnEvpMacFetch](
            crypto_dl, "EVP_MAC_fetch"
        )
        self._evp_mac_free = _resolve_sym[FnEvpMacFree](
            crypto_dl, "EVP_MAC_free"
        )
        self._evp_mac_ctx_new = _resolve_sym[FnEvpMacCtxNew](
            crypto_dl, "EVP_MAC_CTX_new"
        )
        self._evp_mac_ctx_free = _resolve_sym[FnEvpMacCtxFree](
            crypto_dl, "EVP_MAC_CTX_free"
        )
        self._evp_mac_init = _resolve_sym[FnEvpMacInit](
            crypto_dl, "EVP_MAC_init"
        )
        self._evp_mac_update = _resolve_sym[FnEvpMacUpdate](
            crypto_dl, "EVP_MAC_update"
        )
        self._evp_mac_final = _resolve_sym[FnEvpMacFinal](
            crypto_dl, "EVP_MAC_final"
        )
        self._rand_bytes_ex = _resolve_sym[FnRandBytesEx](
            crypto_dl, "RAND_bytes_ex"
        )
        self._err_get_error = _resolve_sym[FnErrGetError](
            crypto_dl, "ERR_get_error"
        )
        self._err_clear_error = _resolve_sym[FnErrClearError](
            crypto_dl, "ERR_clear_error"
        )
        self._err_error_string_n = _resolve_sym[FnErrErrorStringN](
            crypto_dl, "ERR_error_string_n"
        )
        self._crypto_malloc = _resolve_sym[FnCryptoMalloc](
            crypto_dl, "CRYPTO_malloc"
        )
        self._crypto_free = _resolve_sym[FnCryptoFree](crypto_dl, "CRYPTO_free")
        self._openssl_cleanse = _resolve_sym[FnOpensslCleanse](
            crypto_dl, "OPENSSL_cleanse"
        )

        self._openssl_init_ssl = init_ssl_fn
        self._tls_method = _resolve_sym[FnTlsMethod](ssl_dl, "TLS_method")
        self._tls_server_method = _resolve_sym[FnTlsMethod](
            ssl_dl, "TLS_server_method"
        )
        self._tls_client_method = _resolve_sym[FnTlsMethod](
            ssl_dl, "TLS_client_method"
        )
        self._ssl_ctx_new_ex = _resolve_sym[FnSslCtxNewEx](
            ssl_dl, "SSL_CTX_new_ex"
        )
        self._ssl_ctx_free = _resolve_sym[FnSslCtxFree](ssl_dl, "SSL_CTX_free")
        self._ssl_ctx_up_ref = _resolve_sym[FnSslCtxUpRef](
            ssl_dl, "SSL_CTX_up_ref"
        )
        self._ssl_ctx_ctrl = _resolve_sym[FnSslCtxCtrl](ssl_dl, "SSL_CTX_ctrl")
        self._ssl_ctx_callback_ctrl = _resolve_sym[FnSslCtxCallbackCtrl](
            ssl_dl, "SSL_CTX_callback_ctrl"
        )
        self._ssl_ctrl = _resolve_sym[FnSslCtrl](ssl_dl, "SSL_ctrl")
        self._ssl_ctx_set_options = _resolve_sym[FnSslCtxSetOptions](
            ssl_dl, "SSL_CTX_set_options"
        )
        self._ssl_ctx_clear_options = _resolve_sym[FnSslCtxClearOptions](
            ssl_dl, "SSL_CTX_clear_options"
        )
        self._ssl_set_options = _resolve_sym[FnSslSetOptions](
            ssl_dl, "SSL_set_options"
        )
        self._ssl_ctx_set_cipher_list = _resolve_sym[FnSslCtxSetStr](
            ssl_dl, "SSL_CTX_set_cipher_list"
        )
        self._ssl_ctx_set_ciphersuites = _resolve_sym[FnSslCtxSetStr](
            ssl_dl, "SSL_CTX_set_ciphersuites"
        )
        self._ssl_ctx_set_default_verify_paths = _resolve_sym[FnSslCtxUnaryInt](
            ssl_dl, "SSL_CTX_set_default_verify_paths"
        )
        self._ssl_ctx_load_verify_file = _resolve_sym[FnSslCtxSetStr](
            ssl_dl, "SSL_CTX_load_verify_file"
        )
        self._ssl_ctx_load_verify_dir = _resolve_sym[FnSslCtxSetStr](
            ssl_dl, "SSL_CTX_load_verify_dir"
        )
        self._ssl_ctx_set_verify = _resolve_sym[FnSslCtxSetVerify](
            ssl_dl, "SSL_CTX_set_verify"
        )
        self._ssl_ctx_get_cert_store = _resolve_sym[FnSslCtxGetPtr](
            ssl_dl, "SSL_CTX_get_cert_store"
        )
        self._ssl_ctx_use_certificate = _resolve_sym[FnSslCtxUseObj](
            ssl_dl, "SSL_CTX_use_certificate"
        )
        self._ssl_ctx_use_private_key = _resolve_sym[FnSslCtxUseObj](
            ssl_dl, "SSL_CTX_use_PrivateKey"
        )
        self._ssl_ctx_check_private_key = _resolve_sym[FnSslCtxUnaryInt](
            ssl_dl, "SSL_CTX_check_private_key"
        )
        self._ssl_ctx_set_alpn_protos = _resolve_sym[FnSslSetAlpnProtos](
            ssl_dl, "SSL_CTX_set_alpn_protos"
        )
        self._ssl_set_alpn_protos = _resolve_sym[FnSslSetAlpnProtos](
            ssl_dl, "SSL_set_alpn_protos"
        )
        self._ssl_ctx_set_alpn_select_cb = _resolve_sym[
            FnSslCtxSetAlpnSelectCb
        ](ssl_dl, "SSL_CTX_set_alpn_select_cb")
        self._ssl_get0_alpn_selected = _resolve_sym[FnSslGet0AlpnSelected](
            ssl_dl, "SSL_get0_alpn_selected"
        )
        self._ssl_ctx_set_tlsext_ticket_key_evp_cb = _resolve_sym[
            FnSslCtxSetTicketKeyEvpCb
        ](ssl_dl, "SSL_CTX_set_tlsext_ticket_key_evp_cb")
        self._ssl_ctx_set_keylog_callback = _resolve_sym[
            FnSslCtxSetCallbackOpt
        ](ssl_dl, "SSL_CTX_set_keylog_callback")
        self._ssl_ctx_set_timeout = _resolve_sym[FnSslCtxSetTimeout](
            ssl_dl, "SSL_CTX_set_timeout"
        )
        self._ssl_ctx_set_ex_data = _resolve_sym[FnSslSetExData](
            ssl_dl, "SSL_CTX_set_ex_data"
        )
        self._ssl_ctx_get_ex_data = _resolve_sym[FnSslGetExData](
            ssl_dl, "SSL_CTX_get_ex_data"
        )
        self._ssl_set_ex_data = _resolve_sym[FnSslSetExData](
            ssl_dl, "SSL_set_ex_data"
        )
        self._ssl_get_ex_data = _resolve_sym[FnSslGetExData](
            ssl_dl, "SSL_get_ex_data"
        )
        self._ssl_ctx_sess_set_new_cb = _resolve_sym[FnSslCtxSetCallbackOpt](
            ssl_dl, "SSL_CTX_sess_set_new_cb"
        )
        self._ssl_ctx_sess_set_remove_cb = _resolve_sym[FnSslCtxSetCallbackOpt](
            ssl_dl, "SSL_CTX_sess_set_remove_cb"
        )
        self._ssl_get_ssl_ctx = _resolve_sym[FnSslGetSslCtx](
            ssl_dl, "SSL_get_SSL_CTX"
        )
        self._ssl_ctx_get0_param = _resolve_sym[FnSslGet0Param](
            ssl_dl, "SSL_CTX_get0_param"
        )
        self._ssl_get0_param = _resolve_sym[FnSslGet0Param](
            ssl_dl, "SSL_get0_param"
        )
        self._ssl_new = _resolve_sym[FnSslNew](ssl_dl, "SSL_new")
        self._ssl_free = _resolve_sym[FnSslFree](ssl_dl, "SSL_free")
        self._ssl_set_ssl_ctx = _resolve_sym[FnSslSetSslCtx](
            ssl_dl, "SSL_set_SSL_CTX"
        )
        self._ssl_set_bio = _resolve_sym[FnSslSetBio](ssl_dl, "SSL_set_bio")
        self._ssl_set_connect_state = _resolve_sym[FnSslVoid](
            ssl_dl, "SSL_set_connect_state"
        )
        self._ssl_set_accept_state = _resolve_sym[FnSslVoid](
            ssl_dl, "SSL_set_accept_state"
        )
        self._ssl_do_handshake = _resolve_sym[FnSslUnaryInt](
            ssl_dl, "SSL_do_handshake"
        )
        self._ssl_read = _resolve_sym[FnSslRead](ssl_dl, "SSL_read")
        self._ssl_write = _resolve_sym[FnSslWrite](ssl_dl, "SSL_write")
        self._ssl_shutdown = _resolve_sym[FnSslUnaryInt](ssl_dl, "SSL_shutdown")
        self._ssl_get_error = _resolve_sym[FnSslGetError](
            ssl_dl, "SSL_get_error"
        )
        self._ssl_get_verify_result = _resolve_sym[FnSslGetVerifyResult](
            ssl_dl, "SSL_get_verify_result"
        )
        self._ssl_get1_peer_certificate = _resolve_sym[
            FnSslGet1PeerCertificate
        ](ssl_dl, "SSL_get1_peer_certificate")
        self._ssl_get_peer_cert_chain = _resolve_sym[FnSslGetPeerCertChain](
            ssl_dl, "SSL_get_peer_cert_chain"
        )
        self._ssl_get0_verified_chain = _resolve_sym[FnSslGet0VerifiedChain](
            ssl_dl, "SSL_get0_verified_chain"
        )
        self._ssl_get_servername = _resolve_sym[FnSslGetServername](
            ssl_dl, "SSL_get_servername"
        )
        self._ssl_session_reused = _resolve_sym[FnSslUnaryInt](
            ssl_dl, "SSL_session_reused"
        )
        self._ssl_get1_session = _resolve_sym[FnSslGet1Session](
            ssl_dl, "SSL_get1_session"
        )
        self._ssl_set_session = _resolve_sym[FnSslSetSession](
            ssl_dl, "SSL_set_session"
        )
        self._ssl_session_up_ref = _resolve_sym[FnSslSessionUpRef](
            ssl_dl, "SSL_SESSION_up_ref"
        )
        self._ssl_session_free = _resolve_sym[FnSslSessionFree](
            ssl_dl, "SSL_SESSION_free"
        )
        self._i2d_ssl_session = _resolve_sym[FnI2dSslSession](
            ssl_dl, "i2d_SSL_SESSION"
        )
        self._d2i_ssl_session = _resolve_sym[FnD2iObj](
            ssl_dl, "d2i_SSL_SESSION"
        )
        self._ssl_get_current_cipher = _resolve_sym[FnSslGetCurrentCipher](
            ssl_dl, "SSL_get_current_cipher"
        )
        self._ssl_cipher_get_name = _resolve_sym[FnSslCipherGetName](
            ssl_dl, "SSL_CIPHER_get_name"
        )
        self._ssl_version = _resolve_sym[FnSslUnaryInt](ssl_dl, "SSL_version")
        self._ssl_key_update = _resolve_sym[FnSslKeyUpdate](
            ssl_dl, "SSL_key_update"
        )
        self._ssl_set_shutdown = _resolve_sym[FnSslSetShutdown](
            ssl_dl, "SSL_set_shutdown"
        )
        self._ssl_get_shutdown = _resolve_sym[FnSslUnaryInt](
            ssl_dl, "SSL_get_shutdown"
        )

        self._ssl_dl = ssl_dl^
        self._crypto_dl = crypto_dl^

        self._libctx = self._ossl_lib_ctx_new()
        if not self._libctx:
            raise TlsError.BACKEND_UNAVAILABLE

        var lock = _ex_init_lock_slot()
        var expected = UInt64(0)
        while (
            lock[].compare_exchange[
                success_ordering=.acquire, failure_ordering=.relaxed
            ](expected, UInt64(1))
            == False
        ):
            expected = UInt64(0)

        var ctx_slot = _ssl_ctx_ex_idx_slot()
        var ctx_enc = ctx_slot[].load[ordering=.relaxed]()
        if ctx_enc == 0:
            var idx = self._crypto_get_ex_new_index(
                CRYPTO_EX_INDEX_SSL_CTX, 0, None, None, None, None
            )
            if idx < 0:
                lock[].store[ordering=.release](UInt64(0))
                if case .some(lctx) = self._libctx:
                    self._ossl_lib_ctx_free(lctx)
                self._libctx = None
                raise TlsError.BACKEND_UNAVAILABLE
            ctx_enc = UInt64(idx + 1)
            ctx_slot[].store[ordering=.release](ctx_enc)

        var ssl_slot = _ssl_ex_idx_slot()
        var ssl_enc = ssl_slot[].load[ordering=.relaxed]()
        if ssl_enc == 0:
            var idx = self._crypto_get_ex_new_index(
                CRYPTO_EX_INDEX_SSL, 0, None, None, None, None
            )
            if idx < 0:
                lock[].store[ordering=.release](UInt64(0))
                if case .some(lctx) = self._libctx:
                    self._ossl_lib_ctx_free(lctx)
                self._libctx = None
                raise TlsError.BACKEND_UNAVAILABLE
            ssl_enc = UInt64(idx + 1)
            ssl_slot[].store[ordering=.release](ssl_enc)

        lock[].store[ordering=.release](UInt64(0))
        self._ssl_ctx_ex_idx = c_int(ctx_enc - 1)
        self._ssl_ex_idx = c_int(ssl_enc - 1)

    def __deinit__(deinit self):
        if case .some(lctx) = self._libctx:
            self._ossl_lib_ctx_free(lctx)

    # ===-------------------------------------------------------------------===#
    # Metadata & Error Helpers
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def libctx(self) raises TlsError -> Opaque:
        if case .some(lctx) = self._libctx:
            return lctx
        raise TlsError.BACKEND_UNAVAILABLE

    @inline(.always)
    def version_major(self) -> UInt32:
        var r = UInt32(self._openssl_version_major())
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_ex_index(self) -> c_int:
        return self._ssl_ctx_ex_idx

    @inline(.always)
    def ssl_ex_index(self) -> c_int:
        return self._ssl_ex_idx

    @inline(.always)
    def err_get_error(self) -> c_ulong:
        var r = self._err_get_error()
        _pin_lib(self)
        return r

    @inline(.always)
    def err_clear_error(self):
        self._err_clear_error()
        _pin_lib(self)

    @inline(.always)
    def pop_error(self) -> UInt64:
        var r = UInt64(self._err_get_error())
        _pin_lib(self)
        return r

    @inline(.always)
    def drain_errors(self) -> UInt64:
        """Synchronously drains OpenSSL's thread-local error queue (`LD-5`)."""
        var r = drain_openssl_error_queue(self._err_get_error)
        _pin_lib(self)
        return r

    @inline(.never)
    def error_string(self, ossl_err: UInt64) -> String:
        var r = format_openssl_error_string(ossl_err, self._err_error_string_n)
        _pin_lib(self)
        return r^

    # ===-------------------------------------------------------------------===#
    # libcrypto Methods (ASAP-pinned across every indirect C call)
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def bio_new_bio_pair(
        self,
        bio1: MutPointer[OpaqueOpt, MutUntrackedOrigin],
        writebuf1: c_size_t,
        bio2: MutPointer[OpaqueOpt, MutUntrackedOrigin],
        writebuf2: c_size_t,
    ) -> c_int:
        var r = self._bio_new_bio_pair(bio1, writebuf1, bio2, writebuf2)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_s_mem(self) -> OpaqueOpt:
        var r = self._bio_s_mem()
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_new(self, method: Opaque) -> OpaqueOpt:
        var r = self._bio_new(method)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_new_mem_buf(self, buf: ImmOpaque, length: c_int) -> OpaqueOpt:
        var r = self._bio_new_mem_buf(buf, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_free(self, b: Opaque) -> c_int:
        var r = self._bio_free(b)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_ctrl(
        self, b: Opaque, cmd: c_int, larg: c_long, parg: OpaqueOpt
    ) -> c_long:
        var r = self._bio_ctrl(b, cmd, larg, parg)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_nread0(
        self,
        bio: Opaque,
        buf: MutPointer[Optional[BytePtr], MutUntrackedOrigin],
    ) -> c_int:
        var r = self._bio_nread0(bio, buf)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_nread(
        self,
        bio: Opaque,
        buf: MutPointer[Optional[BytePtr], MutUntrackedOrigin],
        num: c_int,
    ) -> c_int:
        var r = self._bio_nread(bio, buf, num)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_nwrite0(
        self,
        bio: Opaque,
        buf: MutPointer[Optional[BytePtr], MutUntrackedOrigin],
    ) -> c_int:
        var r = self._bio_nwrite0(bio, buf)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_nwrite(
        self,
        bio: Opaque,
        buf: MutPointer[Optional[BytePtr], MutUntrackedOrigin],
        num: c_int,
    ) -> c_int:
        var r = self._bio_nwrite(bio, buf, num)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_ctrl_pending(self, b: Opaque) -> c_size_t:
        var r = self._bio_ctrl_pending(b)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_ctrl_wpending(self, b: Opaque) -> c_size_t:
        var r = self._bio_ctrl_wpending(b)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_ctrl_get_write_guarantee(self, b: Opaque) -> c_size_t:
        var r = self._bio_ctrl_get_write_guarantee(b)
        _pin_lib(self)
        return r

    @inline(.always)
    def bio_ctrl_get_read_request(self, b: Opaque) -> c_size_t:
        var r = self._bio_ctrl_get_read_request(b)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_verify_param_set_time(self, param: Opaque, t: Int64):
        self._x509_verify_param_set_time(param, t)
        _pin_lib(self)

    @inline(.always)
    def x509_verify_param_set1_host(
        self, param: Opaque, name: CStr, namelen: c_size_t
    ) -> c_int:
        var r = self._x509_verify_param_set1_host(param, name, namelen)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_verify_param_set1_ip_asc(
        self, param: Opaque, ipasc: CStr
    ) -> c_int:
        var r = self._x509_verify_param_set1_ip_asc(param, ipasc)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_verify_param_set_hostflags(self, param: Opaque, flags: c_uint):
        self._x509_verify_param_set_hostflags(param, flags)
        _pin_lib(self)

    @inline(.always)
    def x509_store_add_cert(self, store: Opaque, x: Opaque) -> c_int:
        var r = self._x509_store_add_cert(store, x)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_store_get0_objects(self, store: Opaque) -> OpaqueOpt:
        var r = self._x509_store_get0_objects(store)
        _pin_lib(self)
        return r

    @inline(.always)
    def openssl_sk_num(self, sk: Opaque) -> c_int:
        var r = self._openssl_sk_num(sk)
        _pin_lib(self)
        return r

    @inline(.always)
    def openssl_sk_value(self, sk: Opaque, i: c_int) -> OpaqueOpt:
        var r = self._openssl_sk_value(sk, i)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_object_get0_x509(self, a: Opaque) -> OpaqueOpt:
        var r = self._x509_object_get0_x509(a)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_check_purpose(self, x: Opaque, id: c_int, ca: c_int) -> c_int:
        var r = self._x509_check_purpose(x, id, ca)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_subject_name_hash(self, x: Opaque) -> c_ulong:
        var r = self._x509_subject_name_hash(x)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_issuer_name_hash(self, x: Opaque) -> c_ulong:
        var r = self._x509_issuer_name_hash(x)
        _pin_lib(self)
        return r

    @inline(.always)
    def prewarm_x509(self, x: Opaque):
        """Materializes OpenSSL 3.x lazy `X509` extensions and canonical name
        caches single-threadedly before sharing `x` across worker threads.
        """
        _ = self.x509_check_purpose(x, c_int(-1), c_int(0))
        _ = self.x509_subject_name_hash(x)
        _ = self.x509_issuer_name_hash(x)
        _ = self.drain_errors()

    @inline(.always)
    def x509_free(self, x: Opaque):
        self._x509_free(x)
        _pin_lib(self)

    @inline(.always)
    def x509_up_ref(self, x: Opaque) -> c_int:
        var r = self._x509_up_ref(x)
        _pin_lib(self)
        return r

    @inline(.always)
    def i2d_x509(
        self,
        x: Opaque,
        out_buf: MutPointer[Optional[BytePtr], MutUntrackedOrigin],
    ) -> c_int:
        var r = self._i2d_x509(x, out_buf)
        _pin_lib(self)
        return r

    @inline(.always)
    def d2i_x509(
        self,
        px: OpaqueOpt,
        in_buf: MutPointer[ImmBytePtr, MutUntrackedOrigin],
        length: c_long,
    ) -> OpaqueOpt:
        var r = self._d2i_x509(px, in_buf, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def d2i_auto_private_key(
        self,
        px: OpaqueOpt,
        in_buf: MutPointer[ImmBytePtr, MutUntrackedOrigin],
        length: c_long,
    ) -> OpaqueOpt:
        var r = self._d2i_auto_private_key(px, in_buf, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def d2i_auto_private_key_ex(
        self,
        px: OpaqueOpt,
        in_buf: MutPointer[ImmBytePtr, MutUntrackedOrigin],
        length: c_long,
        lctx: Opaque,
        propq: CStrOpt,
    ) -> OpaqueOpt:
        var r = self._d2i_auto_private_key_ex(px, in_buf, length, lctx, propq)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_get_subject_name(self, x: Opaque) -> OpaqueOpt:
        var r = self._x509_get_subject_name(x)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_get_issuer_name(self, x: Opaque) -> OpaqueOpt:
        var r = self._x509_get_issuer_name(x)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_name_oneline(
        self, a: Opaque, buf: Optional[CharPtr], size: c_int
    ) -> CStrOpt:
        var r = self._x509_name_oneline(a, buf, size)
        _pin_lib(self)
        return r

    @inline(.always)
    def x509_name_print_ex(
        self, out_bio: Opaque, nm: Opaque, indent: c_int, flags: c_ulong
    ) -> c_int:
        var r = self._x509_name_print_ex(out_bio, nm, indent, flags)
        _pin_lib(self)
        return r

    @inline(.always)
    def pem_read_bio_x509(
        self, bp: Opaque, x: OpaqueOpt, cb: OpaqueOpt, u: OpaqueOpt
    ) -> OpaqueOpt:
        var r = self._pem_read_bio_x509(bp, x, cb, u)
        _pin_lib(self)
        return r

    @inline(.always)
    def pem_read_bio_private_key(
        self, bp: Opaque, x: OpaqueOpt, cb: OpaqueOpt, u: OpaqueOpt
    ) -> OpaqueOpt:
        var r = self._pem_read_bio_private_key(bp, x, cb, u)
        _pin_lib(self)
        return r

    @inline(.always)
    def pem_read_bio_private_key_ex(
        self,
        bp: Opaque,
        x: OpaqueOpt,
        cb: OpaqueOpt,
        u: OpaqueOpt,
        lctx: Opaque,
        propq: CStrOpt,
    ) -> OpaqueOpt:
        var r = self._pem_read_bio_private_key_ex(bp, x, cb, u, lctx, propq)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_pkey_free(self, pkey: Opaque):
        self._evp_pkey_free(pkey)
        _pin_lib(self)

    @inline(.always)
    def evp_pkey_up_ref(self, pkey: Opaque) -> c_int:
        var r = self._evp_pkey_up_ref(pkey)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_aes_256_cbc(self) -> OpaqueOpt:
        var r = self._evp_aes_256_cbc()
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_cipher_ctx_new(self) -> OpaqueOpt:
        var r = self._evp_cipher_ctx_new()
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_cipher_ctx_free(self, ctx: Opaque):
        self._evp_cipher_ctx_free(ctx)
        _pin_lib(self)

    @inline(.always)
    def evp_encrypt_init_ex(
        self,
        ctx: Opaque,
        cipher: OpaqueOpt,
        impl: OpaqueOpt,
        key: Optional[ImmBytePtr],
        iv: Optional[ImmBytePtr],
    ) -> c_int:
        var r = self._evp_encrypt_init_ex(ctx, cipher, impl, key, iv)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_encrypt_update(
        self,
        ctx: Opaque,
        out_buf: BytePtr,
        outl: MutPointer[c_int, MutUntrackedOrigin],
        inp: ImmBytePtr,
        inl: c_int,
    ) -> c_int:
        var r = self._evp_encrypt_update(ctx, out_buf, outl, inp, inl)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_encrypt_final_ex(
        self,
        ctx: Opaque,
        out_buf: BytePtr,
        outl: MutPointer[c_int, MutUntrackedOrigin],
    ) -> c_int:
        var r = self._evp_encrypt_final_ex(ctx, out_buf, outl)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_decrypt_init_ex(
        self,
        ctx: Opaque,
        cipher: OpaqueOpt,
        impl: OpaqueOpt,
        key: Optional[ImmBytePtr],
        iv: Optional[ImmBytePtr],
    ) -> c_int:
        var r = self._evp_decrypt_init_ex(ctx, cipher, impl, key, iv)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_decrypt_update(
        self,
        ctx: Opaque,
        out_buf: BytePtr,
        outl: MutPointer[c_int, MutUntrackedOrigin],
        inp: ImmBytePtr,
        inl: c_int,
    ) -> c_int:
        var r = self._evp_decrypt_update(ctx, out_buf, outl, inp, inl)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_decrypt_final_ex(
        self,
        ctx: Opaque,
        out_buf: BytePtr,
        outl: MutPointer[c_int, MutUntrackedOrigin],
    ) -> c_int:
        var r = self._evp_decrypt_final_ex(ctx, out_buf, outl)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_mac_fetch(
        self, lctx: Opaque, algorithm: CStr, properties: CStrOpt
    ) -> OpaqueOpt:
        var r = self._evp_mac_fetch(lctx, algorithm, properties)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_mac_free(self, mac: Opaque):
        self._evp_mac_free(mac)
        _pin_lib(self)

    @inline(.always)
    def evp_mac_ctx_new(self, mac: Opaque) -> OpaqueOpt:
        var r = self._evp_mac_ctx_new(mac)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_mac_ctx_free(self, ctx: Opaque):
        self._evp_mac_ctx_free(ctx)
        _pin_lib(self)

    @inline(.always)
    def evp_mac_init(
        self,
        ctx: Opaque,
        key: Optional[ImmBytePtr],
        keylen: c_size_t,
        params: Optional[ImmPointer[OsslParam, ImmUntrackedOrigin]],
    ) -> c_int:
        var r = self._evp_mac_init(ctx, key, keylen, params)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_mac_update(
        self, ctx: Opaque, data: ImmBytePtr, datalen: c_size_t
    ) -> c_int:
        var r = self._evp_mac_update(ctx, data, datalen)
        _pin_lib(self)
        return r

    @inline(.always)
    def evp_mac_final(
        self,
        ctx: Opaque,
        out_buf: Optional[BytePtr],
        outl: MutPointer[c_size_t, MutUntrackedOrigin],
        outsize: c_size_t,
    ) -> c_int:
        var r = self._evp_mac_final(ctx, out_buf, outl, outsize)
        _pin_lib(self)
        return r

    @inline(.always)
    def rand_bytes_ex(
        self, lctx: Opaque, buf: BytePtr, num: c_size_t, strength: c_uint
    ) -> c_int:
        var r = self._rand_bytes_ex(lctx, buf, num, strength)
        _pin_lib(self)
        return r

    @inline(.always)
    def crypto_malloc(
        self, num: c_size_t, file: CStrOpt, line: c_int
    ) -> OpaqueOpt:
        var r = self._crypto_malloc(num, file, line)
        _pin_lib(self)
        return r

    @inline(.always)
    def crypto_free(self, ptr: OpaqueOpt, file: CStrOpt, line: c_int):
        self._crypto_free(ptr, file, line)
        _pin_lib(self)

    @inline(.always)
    def openssl_cleanse(self, ptr: Opaque, length: c_size_t):
        self._openssl_cleanse(ptr, length)
        _pin_lib(self)

    # ===-------------------------------------------------------------------===#
    # libssl Methods (ASAP-pinned across every indirect C call)
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def tls_method(self) -> OpaqueOpt:
        var r = self._tls_method()
        _pin_lib(self)
        return r

    @inline(.always)
    def tls_server_method(self) -> OpaqueOpt:
        var r = self._tls_server_method()
        _pin_lib(self)
        return r

    @inline(.always)
    def tls_client_method(self) -> OpaqueOpt:
        var r = self._tls_client_method()
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_new_ex(
        self, lctx: Opaque, propq: CStrOpt, meth: Opaque
    ) -> OpaqueOpt:
        var r = self._ssl_ctx_new_ex(lctx, propq, meth)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_free(self, ctx: Opaque):
        self._ssl_ctx_free(ctx)
        _pin_lib(self)

    @inline(.always)
    def ssl_ctx_up_ref(self, ctx: Opaque) -> c_int:
        var r = self._ssl_ctx_up_ref(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_ctrl(
        self, ctx: Opaque, cmd: c_int, larg: c_long, parg: OpaqueOpt
    ) -> c_long:
        var r = self._ssl_ctx_ctrl(ctx, cmd, larg, parg)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_callback_ctrl(
        self, ctx: Opaque, cmd: c_int, cb: OpaqueOpt
    ) -> c_long:
        var r = self._ssl_ctx_callback_ctrl(ctx, cmd, cb)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctrl(
        self, ssl: Opaque, cmd: c_int, larg: c_long, parg: OpaqueOpt
    ) -> c_long:
        var r = self._ssl_ctrl(ssl, cmd, larg, parg)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_options(self, ctx: Opaque, op: UInt64) -> UInt64:
        var r = self._ssl_ctx_set_options(ctx, op)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_clear_options(self, ctx: Opaque, op: UInt64) -> UInt64:
        var r = self._ssl_ctx_clear_options(ctx, op)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_options(self, ssl: Opaque, op: UInt64) -> UInt64:
        var r = self._ssl_set_options(ssl, op)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_cipher_list(self, ctx: Opaque, s: CStr) -> c_int:
        var r = self._ssl_ctx_set_cipher_list(ctx, s)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_ciphersuites(self, ctx: Opaque, s: CStr) -> c_int:
        var r = self._ssl_ctx_set_ciphersuites(ctx, s)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_default_verify_paths(self, ctx: Opaque) -> c_int:
        var r = self._ssl_ctx_set_default_verify_paths(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_load_verify_file(self, ctx: Opaque, cafile: CStr) -> c_int:
        var r = self._ssl_ctx_load_verify_file(ctx, cafile)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_load_verify_dir(self, ctx: Opaque, capath: CStr) -> c_int:
        var r = self._ssl_ctx_load_verify_dir(ctx, capath)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_verify(self, ctx: Opaque, mode: c_int, cb: OpaqueOpt):
        self._ssl_ctx_set_verify(ctx, mode, cb)
        _pin_lib(self)

    @inline(.always)
    def ssl_ctx_get_cert_store(self, ctx: Opaque) -> OpaqueOpt:
        var r = self._ssl_ctx_get_cert_store(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_use_certificate(self, ctx: Opaque, x: Opaque) -> c_int:
        var r = self._ssl_ctx_use_certificate(ctx, x)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_use_private_key(self, ctx: Opaque, pkey: Opaque) -> c_int:
        var r = self._ssl_ctx_use_private_key(ctx, pkey)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_check_private_key(self, ctx: Opaque) -> c_int:
        var r = self._ssl_ctx_check_private_key(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_alpn_protos(
        self, ctx: Opaque, protos: ImmBytePtr, length: c_uint
    ) -> c_int:
        var r = self._ssl_ctx_set_alpn_protos(ctx, protos, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_alpn_protos(
        self, ssl: Opaque, protos: ImmBytePtr, length: c_uint
    ) -> c_int:
        var r = self._ssl_set_alpn_protos(ssl, protos, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_alpn_select_cb(
        self, ctx: Opaque, cb: OpaqueOpt, arg: OpaqueOpt
    ):
        self._ssl_ctx_set_alpn_select_cb(ctx, cb, arg)
        _pin_lib(self)

    @inline(.always)
    def ssl_get0_alpn_selected(
        self,
        ssl: Opaque,
        data: MutPointer[ImmBytePtr, MutUntrackedOrigin],
        length: MutPointer[c_uint, MutUntrackedOrigin],
    ):
        self._ssl_get0_alpn_selected(ssl, data, length)
        _pin_lib(self)

    @inline(.always)
    def ssl_ctx_set_tlsext_ticket_key_evp_cb(
        self, ctx: Opaque, cb: OpaqueOpt
    ) -> c_int:
        var r = self._ssl_ctx_set_tlsext_ticket_key_evp_cb(ctx, cb)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_keylog_callback(self, ctx: Opaque, cb: OpaqueOpt):
        self._ssl_ctx_set_keylog_callback(ctx, cb)
        _pin_lib(self)

    @inline(.always)
    def ssl_ctx_set_timeout(self, ctx: Opaque, t: c_long) -> c_long:
        var r = self._ssl_ctx_set_timeout(ctx, t)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_set_ex_data(
        self, ctx: Opaque, idx: c_int, data: OpaqueOpt
    ) -> c_int:
        var r = self._ssl_ctx_set_ex_data(ctx, idx, data)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_get_ex_data(self, ctx: Opaque, idx: c_int) -> OpaqueOpt:
        var r = self._ssl_ctx_get_ex_data(ctx, idx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_ex_data(
        self, ssl: Opaque, idx: c_int, data: OpaqueOpt
    ) -> c_int:
        var r = self._ssl_set_ex_data(ssl, idx, data)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_ex_data(self, ssl: Opaque, idx: c_int) -> OpaqueOpt:
        var r = self._ssl_get_ex_data(ssl, idx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_sess_set_new_cb(self, ctx: Opaque, cb: OpaqueOpt):
        self._ssl_ctx_sess_set_new_cb(ctx, cb)
        _pin_lib(self)

    @inline(.always)
    def ssl_ctx_sess_set_remove_cb(self, ctx: Opaque, cb: OpaqueOpt):
        self._ssl_ctx_sess_set_remove_cb(ctx, cb)
        _pin_lib(self)

    @inline(.always)
    def ssl_get_ssl_ctx(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get_ssl_ctx(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_ctx_get0_param(self, ctx: Opaque) -> OpaqueOpt:
        var r = self._ssl_ctx_get0_param(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get0_param(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get0_param(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_new(self, ctx: Opaque) -> OpaqueOpt:
        var r = self._ssl_new(ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_free(self, ssl: Opaque):
        self._ssl_free(ssl)
        _pin_lib(self)

    @inline(.always)
    def ssl_set_ssl_ctx(self, ssl: Opaque, ctx: Opaque) -> OpaqueOpt:
        var r = self._ssl_set_ssl_ctx(ssl, ctx)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_bio(self, ssl: Opaque, rbio: Opaque, wbio: Opaque):
        self._ssl_set_bio(ssl, rbio, wbio)
        _pin_lib(self)

    @inline(.always)
    def ssl_set_connect_state(self, ssl: Opaque):
        self._ssl_set_connect_state(ssl)
        _pin_lib(self)

    @inline(.always)
    def ssl_set_accept_state(self, ssl: Opaque):
        self._ssl_set_accept_state(ssl)
        _pin_lib(self)

    @inline(.always)
    def ssl_do_handshake(self, ssl: Opaque) -> c_int:
        var r = self._ssl_do_handshake(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_read(self, ssl: Opaque, buf: Opaque, num: c_int) -> c_int:
        var r = self._ssl_read(ssl, buf, num)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_write(self, ssl: Opaque, buf: ImmOpaque, num: c_int) -> c_int:
        var r = self._ssl_write(ssl, buf, num)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_shutdown(self, ssl: Opaque) -> c_int:
        var r = self._ssl_shutdown(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_error(self, ssl: Opaque, ret: c_int) -> c_int:
        var r = self._ssl_get_error(ssl, ret)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_verify_result(self, ssl: Opaque) -> c_long:
        var r = self._ssl_get_verify_result(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get1_peer_certificate(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get1_peer_certificate(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_peer_cert_chain(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get_peer_cert_chain(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get0_verified_chain(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get0_verified_chain(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_servername(self, ssl: Opaque, typ: c_int) -> CStrOpt:
        var r = self._ssl_get_servername(ssl, typ)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_session_reused(self, ssl: Opaque) -> c_int:
        var r = self._ssl_session_reused(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get1_session(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get1_session(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_session(self, ssl: Opaque, sess: Opaque) -> c_int:
        var r = self._ssl_set_session(ssl, sess)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_session_up_ref(self, sess: Opaque) -> c_int:
        var r = self._ssl_session_up_ref(sess)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_session_free(self, sess: Opaque):
        self._ssl_session_free(sess)
        _pin_lib(self)

    @inline(.always)
    def i2d_ssl_session(
        self,
        sess: Opaque,
        out_buf: Optional[MutPointer[Optional[BytePtr], MutUntrackedOrigin]],
    ) -> c_int:
        var r = self._i2d_ssl_session(sess, out_buf)
        _pin_lib(self)
        return r

    @inline(.always)
    def d2i_ssl_session(
        self,
        ps: OpaqueOpt,
        in_buf: MutPointer[ImmBytePtr, MutUntrackedOrigin],
        length: c_long,
    ) -> OpaqueOpt:
        var r = self._d2i_ssl_session(ps, in_buf, length)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_get_current_cipher(self, ssl: Opaque) -> OpaqueOpt:
        var r = self._ssl_get_current_cipher(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_cipher_get_name(self, cipher: Opaque) -> CStrOpt:
        var r = self._ssl_cipher_get_name(cipher)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_version(self, ssl: Opaque) -> c_int:
        var r = self._ssl_version(ssl)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_key_update(self, ssl: Opaque, updatetype: c_int) -> c_int:
        var r = self._ssl_key_update(ssl, updatetype)
        _pin_lib(self)
        return r

    @inline(.always)
    def ssl_set_shutdown(self, ssl: Opaque, mode: c_int):
        self._ssl_set_shutdown(ssl, mode)
        _pin_lib(self)

    @inline(.always)
    def ssl_get_shutdown(self, ssl: Opaque) -> c_int:
        var r = self._ssl_get_shutdown(ssl)
        _pin_lib(self)
        return r
