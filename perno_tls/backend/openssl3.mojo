"""OpenSSL 3.x implementation of `TlsBackend` with refcounted `OSSL_LIB_CTX` teardown."""

from std.ffi import c_int, c_long, c_size_t
from std.memory import ArcPointer, Pointer

from perno_tls.backend.`trait` import (
    BioHandle,
    TlsBackend,
    X509Handle,
    X509VerifyParamHandle,
)
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.ffi.openssl3 import (
    BIO_C_SHUTDOWN_WR,
    OpaqueOpt,
    OpenSslLib,
)


struct OpenSsl3Backend(TlsBackend):
    """Thread-safe, atomic-refcounted OpenSSL 3.x backend handle.

    Holds `ArcPointer[OpenSslLib]` so all `SSL_CTX*`, `SSL*`, `BIO*`, `X509*`,
    `EVP_PKEY*`, and `SSL_SESSION*` owners can retain a reference to `OpenSslLib`,
    guaranteeing `OSSL_LIB_CTX_free` and `dlclose()` run strictly after every
    OpenSSL object has been freed.
    """

    var _lib: ArcPointer[OpenSslLib]

    def __init__(out self) raises TlsError:
        self._lib = ArcPointer(OpenSslLib())

    def __init__(out self, var lib: ArcPointer[OpenSslLib]):
        self._lib = lib^

    def lib[
        self_life: ImmOrigin
    ](ref[self_life] self) -> ref[self_life] OpenSslLib:
        """Returns an immutable reference to the cached `OpenSslLib` table."""
        return (
            Pointer(to=self._lib[]).as_imm().unsafe_origin_cast[self_life]()[]
        )

    @inline(.always)
    def lib_arc(self) -> ArcPointer[OpenSslLib]:
        """Clones the underlying atomic refcount to `OpenSslLib`."""
        return self._lib

    @inline(.always)
    def backend_name(self) -> StaticString:
        return "openssl3"

    @inline(.always)
    def version_major(self) -> UInt32:
        return self._lib[].version_major()

    def create_bio_pair(
        self, buf_size: Int
    ) raises TlsError -> Tuple[BioHandle, BioHandle]:
        if buf_size <= 0:
            raise TlsError.INVALID_CONFIG
        var bio1: OpaqueOpt = None
        var bio2: OpaqueOpt = None
        var p1 = Pointer(to=bio1).unsafe_origin_cast[MutUntrackedOrigin]()
        var p2 = Pointer(to=bio2).unsafe_origin_cast[MutUntrackedOrigin]()
        var rc = self._lib[].bio_new_bio_pair(
            p1, c_size_t(buf_size), p2, c_size_t(buf_size)
        )
        _ = self._lib[].drain_errors()
        if rc != 1:
            if case .some(b1) = bio1:
                _ = self._lib[].bio_free(b1)
            if case .some(b2) = bio2:
                _ = self._lib[].bio_free(b2)
            raise TlsError.OPENSSL_ERROR
        guard case .some(b1) = bio1 else:
            raise TlsError.OPENSSL_ERROR
        guard case .some(b2) = bio2 else:
            _ = self._lib[].bio_free(b1)
            raise TlsError.OPENSSL_ERROR
        return (b1, b2)

    @inline(.always)
    def free_bio(self, bio: BioHandle):
        _ = self._lib[].bio_free(bio)

    @inline(.always)
    def bio_ctrl_pending(self, bio: BioHandle) -> Int:
        return Int(self._lib[].bio_ctrl_pending(bio))

    @inline(.always)
    def bio_ctrl_write_guarantee(self, bio: BioHandle) -> Int:
        return Int(self._lib[].bio_ctrl_get_write_guarantee(bio))

    @inline(.always)
    def bio_shutdown_wr(self, bio: BioHandle) -> Int:
        return Int(
            self._lib[].bio_ctrl(bio, BIO_C_SHUTDOWN_WR, c_long(0), None)
        )

    @inline(.always)
    def set_verify_time(self, param: X509VerifyParamHandle, unix_secs: Int64):
        self._lib[].x509_verify_param_set_time(param, unix_secs)

    @inline(.always)
    def prewarm_x509(self, x: X509Handle):
        """Materializes OpenSSL 3.x lazy `X509` caches prior to sharing."""
        self._lib[].prewarm_x509(x)

    @inline(.always)
    def drain_errors(self) -> UInt64:
        return self._lib[].drain_errors()

    @inline(.never)
    def error_string(self, ossl_err: UInt64) -> String:
        return self._lib[].error_string(ossl_err)

    @inline(.never)
    def error_context(
        self,
        err: TlsError,
        op: StaticString,
        ossl_err: UInt64 = 0,
        verify_code: Int32 = 0,
        var detail: String = String(),
    ) -> TlsErrorContext:
        var reason = (
            self._lib[].error_string(ossl_err) if ossl_err != 0 else String()
        )
        return err.with_context(
            op,
            ossl_err=ossl_err,
            verify_code=verify_code,
            ossl_reason=reason^,
            detail=detail^,
        )
