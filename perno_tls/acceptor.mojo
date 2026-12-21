"""`Send + Copyable` server `TlsAcceptor` with wait-free SNI snapshot acquire & atomic hot reload."""

from std.atomic import Atomic
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)

from perno import Duration, StopToken
from perno.spi import AsyncRead, AsyncWrite, Io, Send, SpinLock, Sync
from perno_tls._compat import forget_deinit
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.config import TlsServerConfig
from perno_tls.context import ServerSnapshotController
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.session import TlsSession
from perno_tls.stream import TlsStream, _abort_underlying_stream
from perno_tls.tickets import TicketKey


struct _AcceptorBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var controller: ServerSnapshotController


def _alloc_acceptor_box(
    var backend: OpenSsl3Backend,
    var config: TlsServerConfig,
) raises TlsError -> MutPointer[_AcceptorBox, MutUntrackedOrigin]:
    var built = ServerSnapshotController(backend^, config^)

    var layout = Layout[_AcceptorBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    var cur_addr = built._current.load[ordering=.relaxed]()

    def _init_one() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    def _init_cur() {imm cur_addr} -> Atomic[UInt64]:
        return Atomic[UInt64](cur_addr)

    def _init_zero() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(0))

    def _init_lock() -> SpinLock:
        return SpinLock()

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_one)
    var ctrl = Pointer(to=ptr[].controller)
    Pointer(to=ctrl[]._backend).unsafe_write(
        Pointer(to=built._backend).unsafe_take_pointee()
    )
    Pointer(to=ctrl[]._config).unsafe_write(
        Pointer(to=built._config).unsafe_take_pointee()
    )
    Pointer(to=ctrl[]._ticket_ring).unsafe_write(
        Pointer(to=built._ticket_ring).unsafe_take_pointee()
    )
    Pointer(to=ctrl[]._current).unsafe_write(init_with=_init_cur)
    Pointer(to=ctrl[]._acquiring).unsafe_write(init_with=_init_zero)
    Pointer(to=ctrl[]._reload_lock).unsafe_write(init_with=_init_lock)
    Pointer(to=ctrl[]._config_gen).unsafe_write(init_with=_init_zero)
    Pointer(to=ctrl[]._ticket_gen).unsafe_write(init_with=_init_zero)
    forget_deinit(built^)
    return ptr


@inline(.always)
def _release_acceptor_box(box: MutPointer[_AcceptorBox, MutUntrackedOrigin]):
    if box[].refs.fetch_sub[ordering=.acquire_release](UInt64(1)) == UInt64(1):
        box.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[_AcceptorBox](
                unsafe_owned_ptr=box
            ).unsafe_with_layout(Layout[_AcceptorBox].single())
        )


struct TlsAcceptor(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe, `Send + Copyable` TLS server acceptor with atomic hot reload.

    Wait-free snapshot acquisition lets concurrent `Runtime` shards accept TLS
    connections without locking while `reload()` or `rotate_ticket_keys()` swaps
    certificates, SNI tables, ALPN, OCSP staples, and ticket keys atomically.
    """

    var _box: MutPointer[_AcceptorBox, MutUntrackedOrigin]

    def __init__(
        out self,
        var config: TlsServerConfig,
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError:
        var be = backend.value().copy() if backend else config.cert.backend()
        self._box = _alloc_acceptor_box(be^, config^)

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    @inline(.always)
    def __deinit__(deinit self):
        _release_acceptor_box(self._box)

    @inline(.always)
    def backend(self) -> OpenSsl3Backend:
        return self._box[].controller.backend()

    @inline(.always)
    def ticket_ring_total_keys(self) -> Int:
        return self._box[].controller.ticket_ring_total_keys()

    @inline(.always)
    def reload_count(self) -> UInt64:
        """Returns the number of committed `reload()` swaps on this acceptor (wait-free).
        """
        return self._box[].controller.reload_count()

    @inline(.always)
    def ticket_rotation_count(self) -> UInt64:
        """Returns the number of committed ticket key rotations on this acceptor (wait-free).
        """
        return self._box[].controller.ticket_rotation_count()

    def reload(self, var config: TlsServerConfig) raises TlsError:
        """Atomically swaps active certs/SNI/ALPN/OCSP while preserving `TicketKeyRing`.
        """
        config.validate()
        self._box[].controller.reload(config^)

    def rotate_ticket_keys(self, var new_primary: TicketKey) raises TlsError:
        """Rotates session ticket keys while preserving active certs, SNI, ALPN, mTLS, and OCSP.
        """
        self._box[].controller.rotate_ticket_keys(new_primary^)

    def rotate_ticket_keys_random(self) raises TlsError:
        """Generates a fresh cryptographic `TicketKey` and rotates it as primary.
        """
        var next_key = TicketKey.generate(self.backend())
        self.rotate_ticket_keys(next_key^)

    def accept[
        S: AsyncRead & AsyncWrite & Movable,
        I: Io,
    ](
        self,
        mut io: I,
        var stream: S,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[S]:
        """Performs the server-side TLS handshake over `stream`.

        Guarantees `stream` is closed/aborted before raising if the handshake
        fails, times out, or is canceled via `stop_token` (zero leaked FDs).
        When `err_ctx` is provided, populates structured OpenSSL / X.509
        diagnostics on the error path before aborting the session (zero
        allocation on the happy path).
        """
        var snap_guard = self._box[].controller.acquire()
        var bio_sz = snap_guard.bio_buf_size()
        var ig_eof = snap_guard.ignore_unexpected_eof()
        var wait_cn = snap_guard.wait_for_peer_close_notify()
        var alpn_req = snap_guard.alpn_required()
        var session: TlsSession
        try:
            session = TlsSession.new_server(
                self.backend(),
                snap_guard^,
                bio_buf_size=bio_sz,
                ignore_unexpected_eof=ig_eof,
                wait_for_peer_close_notify=wait_cn,
                alpn_required=alpn_req,
            )
        except err:
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.backend().error_context(err, "tls_accept")
            _abort_underlying_stream(stream^, io)
            raise err

        var tls = TlsStream[S](stream^, session^)
        try:
            tls.handshake_with(io, timeout, stop_token)
            return tls^
        except err:
            if case .some(ctx_ptr) = err_ctx:
                var captured = tls.last_error_context("tls_handshake")
                if captured.err == TlsError.OK:
                    captured = self.backend().error_context(
                        err, "tls_handshake"
                    )
                ctx_ptr[] = captured^
            tls^.abort(io)
            raise err

    def accept[
        S: AsyncRead & AsyncWrite & Movable,
        I: Io,
    ](
        self,
        mut io: I,
        var stream: S,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[S]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        return self.accept(
            io,
            stream^,
            timeout,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUntrackedOrigin]()),
        )
