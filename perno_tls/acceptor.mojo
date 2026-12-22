"""`Send + Copyable` server `TlsAcceptor` and `TlsReloadHandle` with wait-free SNI snapshot acquire & atomic hot reload."""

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
from perno_tls.stats import TlsRuntimeStats, TlsStatsCollector
from perno_tls.stream import TlsStream, _abort_underlying_stream
from perno_tls.tickets import TicketKey


struct _AcceptorBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var controller: ServerSnapshotController
    var stats: Optional[TlsStatsCollector]


def _alloc_acceptor_box(
    var backend: OpenSsl3Backend,
    var config: TlsServerConfig,
) raises TlsError -> MutPointer[_AcceptorBox, MutUnsafeUntrackedOrigin]:
    var stats_opt: Optional[TlsStatsCollector] = None
    if config.tls_config.enable_stats:
        stats_opt = Optional(TlsStatsCollector())
    var built = ServerSnapshotController(backend^, config^)

    var layout = Layout[_AcceptorBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    var cur_addr = built._current.load[ordering=.relaxed]()
    var key_cnt = built._ticket_key_count.load[ordering=.relaxed]()

    def _init_one() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    def _init_cur() {imm cur_addr} -> Atomic[UInt64]:
        return Atomic[UInt64](cur_addr)

    def _init_key_cnt() {imm key_cnt} -> Atomic[UInt64]:
        return Atomic[UInt64](key_cnt)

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
    Pointer(to=ctrl[]._ticket_key_count).unsafe_write(init_with=_init_key_cnt)
    Pointer(to=ptr[].stats).unsafe_write(stats_opt^)
    forget_deinit(built^)
    return ptr


@inline(.always)
def _release_acceptor_box(
    box: MutPointer[_AcceptorBox, MutUnsafeUntrackedOrigin],
):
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

    var _box: MutPointer[_AcceptorBox, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var config: TlsServerConfig,
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError:
        var be: OpenSsl3Backend
        if case .some(ref explicit_be) = backend:
            be = explicit_be.copy()
        else:
            be = config.cert.backend()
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

    @inline(.always)
    def reload_handle(self) -> TlsReloadHandle:
        """Creates a lightweight `TlsReloadHandle` sharing this acceptor's wait-free reload state.
        """
        return TlsReloadHandle(self)

    @inline(.always)
    def stats(self) -> TlsRuntimeStats:
        """Returns an atomic snapshot of opt-in `TlsRuntimeStats` (zeroed when `enable_stats=False`).
        """
        if case .some(ref st) = self._box.as_imm()[].stats:
            return st.snapshot()
        return TlsRuntimeStats()

    @inline(.always)
    def reset_stats(self):
        """Resets opt-in `TlsRuntimeStats` counters (no-op when `enable_stats=False`).
        """
        if case .some(ref st) = self._box.as_imm()[].stats:
            st.reset()

    @inline(.always)
    def stats_collector(self) -> Optional[TlsStatsCollector]:
        """Returns a refcounted handle to the opt-in `TlsStatsCollector`, if enabled.
        """
        return self._box.as_imm()[].stats.copy()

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
            MutPointer[TlsErrorContext, MutUnsafeUntrackedOrigin]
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
        var stats_opt = self._box.as_imm()[].stats.copy()
        var session: TlsSession
        try:
            session = TlsSession.new_server(
                self.backend(),
                snap_guard^,
                bio_buf_size=bio_sz,
                ignore_unexpected_eof=ig_eof,
                wait_for_peer_close_notify=wait_cn,
                alpn_required=alpn_req,
                stats=stats_opt^,
            )
        except err:
            if case .some(ref st) = self._box.as_imm()[].stats:
                st.record_handshake_failure()
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.backend().error_context(err, "tls_accept")
            _abort_underlying_stream(stream^, io)
            raise err

        var tls = TlsStream[S](stream^, session^)
        try:
            tls.handshake_with(io, timeout, stop_token)
            return tls^
        except err:
            tls.session.record_handshake_failure_if_unrecorded()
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
            Optional(err_ctx.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()),
        )


struct TlsReloadHandle(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe (`Send + Sync + Copyable`) hot-reload handle with wait-free atomic counters.

    Shares the exact same wait-free `ServerSnapshotController` as its parent
    `TlsAcceptor`, allowing background control tasks or signal handlers to swap
    certificates/SNI/ALPN/OCSP, rotate session ticket keys, and poll wait-free
    atomic generation counters without locking accept paths.
    """

    var _acceptor: TlsAcceptor

    @inline(.always)
    def __init__(out self, acceptor: TlsAcceptor):
        self._acceptor = acceptor.copy()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        self._acceptor = copy._acceptor.copy()

    @staticmethod
    @inline(.always)
    def from_acceptor(acceptor: TlsAcceptor) -> Self:
        return Self(acceptor)

    @inline(.always)
    def acceptor(self) -> TlsAcceptor:
        """Returns a shared handle to the underlying `TlsAcceptor`."""
        return self._acceptor.copy()

    def reload(self, var config: TlsServerConfig) raises TlsError:
        """Atomically swaps active certs/SNI/ALPN/OCSP while preserving `TicketKeyRing`.
        """
        self._acceptor.reload(config^)

    def rotate_ticket_keys(self, var new_primary: TicketKey) raises TlsError:
        """Rotates session ticket keys while preserving active certs, SNI, ALPN, mTLS, and OCSP.
        """
        self._acceptor.rotate_ticket_keys(new_primary^)

    def rotate_ticket_keys_random(self) raises TlsError:
        """Generates a fresh cryptographic `TicketKey` and rotates it as primary.
        """
        self._acceptor.rotate_ticket_keys_random()

    @inline(.always)
    def reload_count(self) -> UInt64:
        """Returns committed `reload()` swaps (wait-free atomic load)."""
        return self._acceptor.reload_count()

    @inline(.always)
    def ticket_rotation_count(self) -> UInt64:
        """Returns committed `rotate_ticket_keys*()` swaps (wait-free atomic load).
        """
        return self._acceptor.ticket_rotation_count()

    @inline(.always)
    def total_reloads(self) -> UInt64:
        """Returns `reload_count() + ticket_rotation_count()` (wait-free atomic loads).
        """
        return self.reload_count() + self.ticket_rotation_count()

    @inline(.always)
    def ticket_ring_total_keys(self) -> Int:
        """Returns active session ticket key ring size (wait-free atomic load).
        """
        return self._acceptor.ticket_ring_total_keys()

    @inline(.always)
    def stats(self) -> TlsRuntimeStats:
        """Returns an atomic snapshot of opt-in `TlsRuntimeStats`."""
        return self._acceptor.stats()
