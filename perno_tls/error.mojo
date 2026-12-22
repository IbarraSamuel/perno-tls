"""Compact 4-byte `TlsError`, cold-path `TlsErrorContext`, and OpenSSL error queue helpers."""

from std.collections import Array
from std.ffi import c_char, c_size_t, c_ulong
from std.memory import MutPointer, Pointer

from perno import IoError


# ===-----------------------------------------------------------------------===#
# Verified OpenSSL 3.x ERR / X509_V_ERR constants (from err.h, sslerr.h, x509_vfy.h)
# ===-----------------------------------------------------------------------===#

comptime ERR_LIB_EVP: Int32 = 6
comptime ERR_LIB_PEM: Int32 = 9
comptime ERR_LIB_X509: Int32 = 11
comptime ERR_LIB_SSL: Int32 = 20
comptime ERR_LIB_X509V3: Int32 = 34

comptime ERR_LIB_OFFSET: Int = 23
comptime ERR_LIB_MASK: UInt64 = 0xFF
comptime ERR_REASON_MASK: UInt64 = 0x7FFFFF

# Verified in OpenSSL 3.6.5 `sslerr.h`:
#   #define SSL_R_UNEXPECTED_EOF_WHILE_READING 294
comptime SSL_R_UNEXPECTED_EOF_WHILE_READING: Int32 = 294

# Verified in OpenSSL 3.6.5 `x509_vfy.h`:
comptime X509_V_OK: Int32 = 0
comptime X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: Int32 = 2
comptime X509_V_ERR_CERT_NOT_YET_VALID: Int32 = 9
comptime X509_V_ERR_CERT_HAS_EXPIRED: Int32 = 10
comptime X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: Int32 = 18
comptime X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: Int32 = 19
comptime X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: Int32 = 20
comptime X509_V_ERR_INVALID_CA: Int32 = 24
comptime X509_V_ERR_CERT_UNTRUSTED: Int32 = 27
comptime X509_V_ERR_HOSTNAME_MISMATCH: Int32 = 62
comptime X509_V_ERR_IP_ADDRESS_MISMATCH: Int32 = 64


# ===-----------------------------------------------------------------------===#
# TlsErrorCode & 4-byte TrivialRegisterPassable TlsError
# ===-----------------------------------------------------------------------===#


struct TlsErrorCode:
    """Numeric error codes for `TlsError`.

    - `0`: `OK`
    - `[-1999, -1]`: lossless `perno.IoError` pass-through
    - `<= -2000`: TLS-specific error codes
    """

    comptime OK: Int32 = 0
    comptime WANT_READ: Int32 = -2000
    comptime WANT_WRITE: Int32 = -2001
    comptime ZERO_RETURN: Int32 = -2002
    comptime UNEXPECTED_EOF: Int32 = -2003
    comptime HANDSHAKE_FAILED: Int32 = -2004
    comptime CERT_VERIFY_FAILED: Int32 = -2005
    comptime HOSTNAME_MISMATCH: Int32 = -2006
    comptime EXPIRED_CERT: Int32 = -2007
    comptime UNKNOWN_CA: Int32 = -2008
    comptime NO_PEER_CERT: Int32 = -2009
    comptime ALPN_MISMATCH: Int32 = -2010
    comptime SNI_UNRECOGNIZED: Int32 = -2011
    comptime SYSCALL: Int32 = -2012
    comptime OPENSSL_ERROR: Int32 = -2013
    comptime POISONED: Int32 = -2014
    comptime TRUST_STORE_EMPTY: Int32 = -2015
    comptime INVALID_PEM: Int32 = -2016
    comptime KEY_MISMATCH: Int32 = -2017
    comptime BACKEND_UNAVAILABLE: Int32 = -2018
    comptime INVALID_CONFIG: Int32 = -2019
    comptime CLOSED: Int32 = -2020
    comptime NOT_SPLITTABLE: Int32 = -2021


@fieldwise_init
struct TlsError(Defaultable, Equatable, TrivialRegisterPassable, Writable):
    """Compact 4-byte TLS error code preserving `perno.IoError` losslessly.

    - `code == 0`: success (`OK`)
    - `code in [-1999, -1]`: lossless `perno.IoError` pass-through
    - `code <= -2000`: TLS-specific status/error code
    """

    var code: Int32

    comptime OK = Self(TlsErrorCode.OK)
    comptime WANT_READ = Self(TlsErrorCode.WANT_READ)
    comptime WANT_WRITE = Self(TlsErrorCode.WANT_WRITE)
    comptime ZERO_RETURN = Self(TlsErrorCode.ZERO_RETURN)
    comptime UNEXPECTED_EOF = Self(TlsErrorCode.UNEXPECTED_EOF)
    comptime HANDSHAKE_FAILED = Self(TlsErrorCode.HANDSHAKE_FAILED)
    comptime CERT_VERIFY_FAILED = Self(TlsErrorCode.CERT_VERIFY_FAILED)
    comptime HOSTNAME_MISMATCH = Self(TlsErrorCode.HOSTNAME_MISMATCH)
    comptime EXPIRED_CERT = Self(TlsErrorCode.EXPIRED_CERT)
    comptime UNKNOWN_CA = Self(TlsErrorCode.UNKNOWN_CA)
    comptime NO_PEER_CERT = Self(TlsErrorCode.NO_PEER_CERT)
    comptime ALPN_MISMATCH = Self(TlsErrorCode.ALPN_MISMATCH)
    comptime SNI_UNRECOGNIZED = Self(TlsErrorCode.SNI_UNRECOGNIZED)
    comptime SYSCALL = Self(TlsErrorCode.SYSCALL)
    comptime OPENSSL_ERROR = Self(TlsErrorCode.OPENSSL_ERROR)
    comptime POISONED = Self(TlsErrorCode.POISONED)
    comptime TRUST_STORE_EMPTY = Self(TlsErrorCode.TRUST_STORE_EMPTY)
    comptime INVALID_PEM = Self(TlsErrorCode.INVALID_PEM)
    comptime KEY_MISMATCH = Self(TlsErrorCode.KEY_MISMATCH)
    comptime BACKEND_UNAVAILABLE = Self(TlsErrorCode.BACKEND_UNAVAILABLE)
    comptime INVALID_CONFIG = Self(TlsErrorCode.INVALID_CONFIG)
    comptime CLOSED = Self(TlsErrorCode.CLOSED)
    comptime NOT_SPLITTABLE = Self(TlsErrorCode.NOT_SPLITTABLE)

    @inline(.always)
    def __init__(out self):
        self.code = TlsErrorCode.OK

    @inline(.always)
    @staticmethod
    def from_io_error(err: IoError) -> Self:
        """Wraps a `perno.IoError` losslessly when `code in [-1999, 0]`."""
        if err.code >= 0:
            return Self.OK
        if err.code >= -1999:
            return Self(err.code)
        return Self.SYSCALL

    @inline(.always)
    def is_ok(self) -> Bool:
        return self.code >= 0

    @inline(.always)
    def is_io_error(self) -> Bool:
        return self.code >= -1999 and self.code <= -1

    @inline(.always)
    def as_io_error(self) -> Optional[IoError]:
        if self.is_io_error():
            return IoError(self.code)
        return None

    @inline(.always)
    def to_io_error(self) -> IoError:
        """Maps `TlsError` to `perno.IoError` for `AsyncRead`/`AsyncWrite`."""
        if self.code >= 0:
            return IoError.OK
        if self.is_io_error():
            return IoError(self.code)
        match self.code:
            case == TlsErrorCode.WANT_READ | == TlsErrorCode.WANT_WRITE:
                return IoError.AGAIN
            case == TlsErrorCode.ZERO_RETURN:
                return IoError.EOF
            case == TlsErrorCode.UNEXPECTED_EOF | == TlsErrorCode.POISONED:
                return IoError.CONNABORTED
            case (
                == TlsErrorCode.CERT_VERIFY_FAILED |
                == TlsErrorCode.HOSTNAME_MISMATCH |
                == TlsErrorCode.EXPIRED_CERT |
                == TlsErrorCode.UNKNOWN_CA |
                == TlsErrorCode.NO_PEER_CERT
            ):
                return IoError.PERM
            case (
                == TlsErrorCode.INVALID_CONFIG |
                == TlsErrorCode.INVALID_PEM |
                == TlsErrorCode.KEY_MISMATCH |
                == TlsErrorCode.NOT_SPLITTABLE
            ):
                return IoError.INVAL
            case == TlsErrorCode.CLOSED:
                return IoError.BADF
            case _:
                return IoError.IO

    @inline(.always)
    def is_transient(self) -> Bool:
        if self.is_io_error():
            return IoError(self.code).is_transient()
        return (
            self.code == TlsErrorCode.WANT_READ
            or self.code == TlsErrorCode.WANT_WRITE
        )

    def write_to(self, mut writer: Some[Writer]):
        if self.code == TlsErrorCode.OK:
            writer.write("TlsError(OK)")
            return
        if self.is_io_error():
            writer.write("TlsError(", IoError(self.code), ")")
            return
        match self.code:
            case == TlsErrorCode.WANT_READ:
                writer.write("TlsError(WANT_READ)")
            case == TlsErrorCode.WANT_WRITE:
                writer.write("TlsError(WANT_WRITE)")
            case == TlsErrorCode.ZERO_RETURN:
                writer.write("TlsError(ZERO_RETURN)")
            case == TlsErrorCode.UNEXPECTED_EOF:
                writer.write("TlsError(UNEXPECTED_EOF)")
            case == TlsErrorCode.HANDSHAKE_FAILED:
                writer.write("TlsError(HANDSHAKE_FAILED)")
            case == TlsErrorCode.CERT_VERIFY_FAILED:
                writer.write("TlsError(CERT_VERIFY_FAILED)")
            case == TlsErrorCode.HOSTNAME_MISMATCH:
                writer.write("TlsError(HOSTNAME_MISMATCH)")
            case == TlsErrorCode.EXPIRED_CERT:
                writer.write("TlsError(EXPIRED_CERT)")
            case == TlsErrorCode.UNKNOWN_CA:
                writer.write("TlsError(UNKNOWN_CA)")
            case == TlsErrorCode.NO_PEER_CERT:
                writer.write("TlsError(NO_PEER_CERT)")
            case == TlsErrorCode.ALPN_MISMATCH:
                writer.write("TlsError(ALPN_MISMATCH)")
            case == TlsErrorCode.SNI_UNRECOGNIZED:
                writer.write("TlsError(SNI_UNRECOGNIZED)")
            case == TlsErrorCode.SYSCALL:
                writer.write("TlsError(SYSCALL)")
            case == TlsErrorCode.OPENSSL_ERROR:
                writer.write("TlsError(OPENSSL_ERROR)")
            case == TlsErrorCode.POISONED:
                writer.write("TlsError(POISONED)")
            case == TlsErrorCode.TRUST_STORE_EMPTY:
                writer.write("TlsError(TRUST_STORE_EMPTY)")
            case == TlsErrorCode.INVALID_PEM:
                writer.write("TlsError(INVALID_PEM)")
            case == TlsErrorCode.KEY_MISMATCH:
                writer.write("TlsError(KEY_MISMATCH)")
            case == TlsErrorCode.BACKEND_UNAVAILABLE:
                writer.write("TlsError(BACKEND_UNAVAILABLE)")
            case == TlsErrorCode.INVALID_CONFIG:
                writer.write("TlsError(INVALID_CONFIG)")
            case == TlsErrorCode.CLOSED:
                writer.write("TlsError(CLOSED)")
            case == TlsErrorCode.NOT_SPLITTABLE:
                writer.write("TlsError(NOT_SPLITTABLE)")
            case _:
                writer.write("TlsError(", self.code, ")")

    @inline(.never)
    def to_error(self) -> Error:
        return Error(String(self))

    @inline(.never)
    def with_context(
        self,
        op: StaticString,
        ossl_err: UInt64 = 0,
        verify_code: Int32 = 0,
        var ossl_reason: String = String(),
        var detail: String = String(),
    ) -> TlsErrorContext:
        """Attaches cold-path structured diagnostics without leaking secrets."""
        return TlsErrorContext(
            self,
            op,
            ossl_err,
            verify_code,
            ossl_reason^,
            detail^,
        )


@fieldwise_init
struct TlsLastError(Defaultable, Equatable, TrivialRegisterPassable):
    """16-byte inline per-direction TLS error slot (zero heap allocation)."""

    var tls_err: TlsError
    var verify_code: Int32
    var ossl_err: UInt64

    @inline(.always)
    def __init__(out self):
        self.tls_err = TlsError.OK
        self.verify_code = 0
        self.ossl_err = 0

    @inline(.always)
    def clear(mut self):
        self.tls_err = TlsError.OK
        self.verify_code = 0
        self.ossl_err = 0

    @inline(.always)
    def set(
        mut self,
        tls_err: TlsError,
        ossl_err: UInt64 = 0,
        verify_code: Int32 = 0,
    ):
        self.tls_err = tls_err
        self.verify_code = verify_code
        self.ossl_err = ossl_err

    @inline(.never)
    def context(
        self,
        op: StaticString = "tls",
        var ossl_reason: String = String(),
        var detail: String = String(),
    ) -> TlsErrorContext:
        return TlsErrorContext(
            self.tls_err,
            op,
            self.ossl_err,
            self.verify_code,
            ossl_reason^,
            detail^,
        )


struct TlsErrorContext(Copyable, Defaultable, Movable, Writable):
    """Cold-path structured TLS diagnostic context.

    Marked `@inline(.never)` on construction and formatting so hot-path I/O
    never pays string allocation overhead. Never stores or emits private key
    bytes, session ticket keys, or handshake session secrets.
    """

    var err: TlsError
    var op: StaticString
    var ossl_err: UInt64
    var verify_code: Int32
    var ossl_reason: String
    var detail: String

    @inline(.always)
    def __init__(out self):
        self.err = TlsError.OK
        self.op = ""
        self.ossl_err = 0
        self.verify_code = 0
        self.ossl_reason = String()
        self.detail = String()

    @inline(.never)
    def __init__(
        out self,
        err: TlsError,
        op: StaticString,
        ossl_err: UInt64 = 0,
        verify_code: Int32 = 0,
        var ossl_reason: String = String(),
        var detail: String = String(),
    ):
        self.err = err
        self.op = op
        self.ossl_err = ossl_err
        self.verify_code = verify_code
        self.ossl_reason = ossl_reason^
        self.detail = detail^

    @inline(.always)
    def is_transient(self) -> Bool:
        return self.err.is_transient()

    @inline(.always)
    def last_error(self) -> TlsLastError:
        """Extracts the compact 16-byte `TlsLastError` snapshot."""
        return TlsLastError(self.err, self.verify_code, self.ossl_err)

    @inline(.never)
    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.op, "(): ", self.err)
        if self.ossl_err != 0:
            writer.write(" ossl_err=0x")
            writer.write(hex(self.ossl_err, prefix=""))
        if self.verify_code != 0:
            writer.write(" verify_code=", self.verify_code)
        if self.ossl_reason.byte_length() > 0:
            writer.write(" (", self.ossl_reason, ")")
        if self.detail.byte_length() > 0:
            writer.write(" [", self.detail, "]")

    @inline(.never)
    def to_error(self) -> Error:
        return Error(String(self))


# ===-----------------------------------------------------------------------===#
# OpenSSL Error Decoding & Synchronous Draining (LD-5)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def err_get_lib(ossl_err: UInt64) -> Int32:
    """Equivalent to OpenSSL `ERR_GET_LIB(errcode)`."""
    return Int32((ossl_err >> UInt64(ERR_LIB_OFFSET)) & ERR_LIB_MASK)


@inline(.always)
def err_get_reason(ossl_err: UInt64) -> Int32:
    """Equivalent to OpenSSL `ERR_GET_REASON(errcode)`."""
    return Int32(ossl_err & ERR_REASON_MASK)


@inline(.always)
def is_unexpected_eof_ossl_err(ossl_err: UInt64) -> Bool:
    """Returns `True` when `ossl_err` is `SSL_R_UNEXPECTED_EOF_WHILE_READING`.
    """
    return (
        err_get_lib(ossl_err) == ERR_LIB_SSL
        and err_get_reason(ossl_err) == SSL_R_UNEXPECTED_EOF_WHILE_READING
    )


@inline(.always)
def map_x509_verify_error(verify_code: Int32) -> TlsError:
    """Maps an OpenSSL `X509_V_ERR_*` code to `TlsError`."""
    match verify_code:
        case == X509_V_OK:
            return TlsError.OK
        case (
            == X509_V_ERR_HOSTNAME_MISMATCH | == X509_V_ERR_IP_ADDRESS_MISMATCH
        ):
            return TlsError.HOSTNAME_MISMATCH
        case == X509_V_ERR_CERT_HAS_EXPIRED | == X509_V_ERR_CERT_NOT_YET_VALID:
            return TlsError.EXPIRED_CERT
        case (
            == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT |
            == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY |
            == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN |
            == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT |
            == X509_V_ERR_INVALID_CA |
            == X509_V_ERR_CERT_UNTRUSTED
        ):
            return TlsError.UNKNOWN_CA
        case _:
            return TlsError.CERT_VERIFY_FAILED


@inline(.always)
def drain_openssl_error_queue(
    err_get_error_fn: def() thin abi("C") -> c_ulong,
) -> UInt64:
    """Synchronously pops and returns the first OpenSSL error, draining the rest.

    Must be called on the executing OS thread before yielding an async fiber
    (`LD-5`) so thread-local OpenSSL error queues never leak across fibers.
    """
    var first = UInt64(err_get_error_fn())
    if first == 0:
        return 0
    while err_get_error_fn() != 0:
        pass
    return first


@inline(.never)
def format_openssl_error_string(
    ossl_err: UInt64,
    err_error_string_n_fn: def(
        c_ulong, MutPointer[c_char, MutUnsafeUntrackedOrigin], c_size_t
    ) thin abi("C") -> None,
) -> String:
    """Cold-path formatter calling `ERR_error_string_n(ossl_err, buf, 256)`."""
    if ossl_err == 0:
        return String()
    var buf = Array[c_char, 256](fill=c_char(0))
    var ptr = Pointer(to=buf[0]).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    err_error_string_n_fn(c_ulong(ossl_err), ptr, c_size_t(256))
    var n = 0
    while n < 256 and buf[n] != c_char(0):
        n += 1
    if n == 0:
        return String()
    var sp = Span[UInt8, MutUnsafeUntrackedOrigin](
        unsafe_ptr=ptr.unsafe_bitcast[UInt8](), length=n
    )
    return String(StringSpan(unsafe_from_utf8=sp))
