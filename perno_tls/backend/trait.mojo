"""Internal `TlsBackend` trait and opaque handle type definitions."""

from std.ffi import c_int, c_long, c_size_t
from std.memory import ImmOpaquePointer, MutOpaquePointer

from perno.spi import Send, Sync
from perno_tls.error import TlsError, TlsErrorContext

comptime BackendOpaque = MutOpaquePointer[MutUnsafeUntrackedOrigin]
comptime BackendImmOpaque = ImmOpaquePointer[ImmUnsafeUntrackedOrigin]
comptime BackendOpaqueOpt = Optional[BackendOpaque]

comptime SslCtxHandle = BackendOpaque
comptime SslHandle = BackendOpaque
comptime BioHandle = BackendOpaque
comptime X509Handle = BackendOpaque
comptime EvpPkeyHandle = BackendOpaque
comptime SslSessionHandle = BackendOpaque
comptime X509VerifyParamHandle = BackendOpaque
comptime X509StoreHandle = BackendOpaque


trait TlsBackend(Copyable, Movable, Send, Sync):
    """Internal abstraction over a TLS cryptographic/record backend."""

    def backend_name(self) -> StaticString:
        ...

    def version_major(self) -> UInt32:
        ...

    def create_bio_pair(
        self, buf_size: Int
    ) raises TlsError -> Tuple[BioHandle, BioHandle]:
        """Creates a memory BIO pair `(internal_bio, network_bio)`."""
        ...

    def free_bio(self, bio: BioHandle):
        ...

    def bio_ctrl_pending(self, bio: BioHandle) -> Int:
        ...

    def bio_ctrl_write_guarantee(self, bio: BioHandle) -> Int:
        ...

    def bio_shutdown_wr(self, bio: BioHandle) -> Int:
        ...

    def set_verify_time(self, param: X509VerifyParamHandle, unix_secs: Int64):
        ...

    def drain_errors(self) -> UInt64:
        ...

    def error_string(self, ossl_err: UInt64) -> String:
        ...

    def error_context(
        self,
        err: TlsError,
        op: StaticString,
        ossl_err: UInt64 = 0,
        verify_code: Int32 = 0,
        var detail: String = String(),
    ) -> TlsErrorContext:
        ...
