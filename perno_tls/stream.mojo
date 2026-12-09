"""Layer-1 `TlsStream[S]`, linear `ClosingTlsStream`, and full-duplex `TlsReadHalf`/`TlsWriteHalf`."""

from std.atomic import Atomic
from std.collections import Array
from std.memory import (
    Layout,
    MaybeUninit,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
    unsafe_memcpy,
)
from std.reflection import reflect

from perno.bytes import BufChain
from perno.core.combinators import WithStopToken, WithTimeout
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.fiber.executor import FiberIo
from perno.io.stream import AsyncRead, AsyncWrite
from perno.io.tcp import (
    OwnedReadHalf,
    OwnedWriteHalf,
    RecvTimeoutSender,
    SendTimeoutSender,
    SockAddr,
    TcpStream,
)
from perno.io.traits import Io, ProactorIo
from perno.proactor.linux_epoll import EpollProactor
from perno.proactor.linux_uring import IoUringProactor
from perno.proactor.macos_kqueue import KqueueProactor
from perno.proactor.noop import NoopProactor
from perno.proactor.sim import SimProactor
from perno.sync.primitives import LocalMutex, LocalMutexGuard
from perno.sys.socket import iovec
from perno_tls._compat import downcast, forget_deinit, rebind_var
from perno_tls.config import TlsVersion
from perno_tls.error import TlsError, TlsErrorContext, TlsLastError
from perno_tls.session import TlsConnectionInfo, TlsSession, _tls_wall_now_secs


# ===-----------------------------------------------------------------------===#
# SplittableStream Trait
# ===-----------------------------------------------------------------------===#


trait SplittableStream(AsyncRead, AsyncWrite, Movable):
    """Stream type that can be split into independent owned read/write halves.
    """

    comptime ReadHalf: AsyncRead & Movable
    comptime WriteHalf: AsyncWrite & Movable

    def into_split(deinit self) -> Tuple[Self.ReadHalf, Self.WriteHalf]:
        ...


# ===-----------------------------------------------------------------------===#
# Underlying Transport Close / Timeout / StopToken Dispatch Helpers
# ===-----------------------------------------------------------------------===#


def _drop_mov[T: Movable](var val: T):
    comptime if conforms_to(T, Deinitable):
        var d = rebind_var[downcast[T, Deinitable]](val^)
        _ = d^
    else:
        forget_deinit(val^)


def _close_underlying_stream[
    S: AsyncRead & AsyncWrite & Movable, I: Io
](var stream: S, mut io: I) raises IoError:
    comptime if S == TcpStream:
        rebind_var[TcpStream](stream^).close(io)
    elif S == OwnedReadHalf:
        rebind_var[OwnedReadHalf](stream^).close(io)
    elif S == OwnedWriteHalf:
        rebind_var[OwnedWriteHalf](stream^).close(io)
    else:
        var s = stream^
        try:
            s.shutdown_write(io)
        except err:
            _drop_mov(s^)
            raise err
        _drop_mov(s^)


def _abort_underlying_stream[
    S: AsyncRead & AsyncWrite & Movable, I: Io
](var stream: S, mut io: I):
    try:
        _close_underlying_stream(stream^, io)
    except:
        pass


def _close_read_half[
    R: AsyncRead & Movable, I: Io
](var half: R, mut io: I) raises IoError:
    comptime if R == OwnedReadHalf:
        rebind_var[OwnedReadHalf](half^).close(io)
    else:
        _drop_mov(half^)


def _close_write_half[
    W: AsyncWrite & Movable, I: Io
](var half: W, mut io: I) raises IoError:
    comptime if W == OwnedWriteHalf:
        rebind_var[OwnedWriteHalf](half^).close(io)
    else:
        var w = half^
        try:
            w.shutdown_write(io)
        except err:
            _drop_mov(w^)
            raise err
        _drop_mov(w^)


def _compute_deadline_ns[
    I: Io
](mut io: I, timeout: Optional[Duration]) -> Optional[UInt64]:
    if case .some(d) = timeout:
        var now = io.io_now_ns()
        var budget = d.as_ns()
        var dl = now + budget
        if dl < now:
            dl = UInt64.max
        return Optional(dl)
    return None


@inline(.always)
def _remaining_ns[
    I: Io
](mut io: I, deadline_ns: Optional[UInt64]) raises IoError -> Optional[UInt64]:
    guard case .some(dl) = deadline_ns else:
        return None
    var now = io.io_now_ns()
    if now >= dl:
        raise IoError.TIMED_OUT
    return Optional(dl - now)


def _recv_timeout_stoppable_fd[
    I: Io
](
    mut io: I,
    fd: Int32,
    buf: Span[mut=True, UInt8, _],
    rem_ns: UInt64,
    stop_token: StopToken,
) raises IoError -> Int:
    var bptr = buf.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
    var blen = len(buf)
    comptime if I == FiberIo[SimProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[SimProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[SimProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[KqueueProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[KqueueProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[KqueueProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[IoUringProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[IoUringProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[IoUringProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[EpollProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[EpollProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[EpollProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[NoopProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[NoopProactor]]()
        return fio[].async_op_stoppable(
            RecvTimeoutSender[NoopProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif reflect[I].base_name() == "ProactorIo":
        if io.io_is_simulated():
            var pio = Pointer(to=io).unsafe_bitcast[
                ProactorIo[origin=MutUntrackedOrigin, P=SimProactor]
            ]()
            return pio[].async_op(
                WithStopToken(
                    RecvTimeoutSender[SimProactor](
                        pio[].proactor_ptr(), fd, bptr, blen, rem_ns
                    ),
                    stop_token,
                )
            )
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_recv_timeout(fd, bptr, blen, rem_ns)
    else:
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_recv_timeout(fd, bptr, blen, rem_ns)


def _send_timeout_stoppable_fd[
    I: Io
](
    mut io: I,
    fd: Int32,
    data: Span[UInt8, _],
    rem_ns: UInt64,
    stop_token: StopToken,
) raises IoError -> Int:
    var bptr = (
        data.unsafe_ptr().as_imm().unsafe_origin_cast[ImmUntrackedOrigin]()
    )
    var blen = len(data)
    comptime if I == FiberIo[SimProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[SimProactor]]()
        return fio[].async_op_stoppable(
            SendTimeoutSender[SimProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[KqueueProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[KqueueProactor]]()
        return fio[].async_op_stoppable(
            SendTimeoutSender[KqueueProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[IoUringProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[IoUringProactor]]()
        return fio[].async_op_stoppable(
            SendTimeoutSender[IoUringProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[EpollProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[EpollProactor]]()
        return fio[].async_op_stoppable(
            SendTimeoutSender[EpollProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif I == FiberIo[NoopProactor]:
        var fio = Pointer(to=io).unsafe_bitcast[FiberIo[NoopProactor]]()
        return fio[].async_op_stoppable(
            SendTimeoutSender[NoopProactor](
                fio[].proactor_ptr(), fd, bptr, blen, rem_ns
            ),
            stop_token,
        )
    elif reflect[I].base_name() == "ProactorIo":
        if io.io_is_simulated():
            var pio = Pointer(to=io).unsafe_bitcast[
                ProactorIo[origin=MutUntrackedOrigin, P=SimProactor]
            ]()
            return pio[].async_op(
                WithStopToken(
                    SendTimeoutSender[SimProactor](
                        pio[].proactor_ptr(), fd, bptr, blen, rem_ns
                    ),
                    stop_token,
                )
            )
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_send_timeout(fd, bptr, blen, rem_ns)
    else:
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return io.io_send_timeout(fd, bptr, blen, rem_ns)


@inline(.always)
def _read_with_ctrl[
    S: AsyncRead & Movable, I: Io
](
    mut stream: S,
    mut io: I,
    buf: Span[mut=True, UInt8, _],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> Int:
    if stop_token.stop_requested():
        raise IoError.STOPPED
    var rem_opt = _remaining_ns(io, deadline_ns)
    var has_stop = stop_token.stop_possible()
    comptime if S == TcpStream or S == OwnedReadHalf:
        var fd: Int32
        comptime if S == TcpStream:
            fd = Pointer(to=stream).unsafe_bitcast[TcpStream]()[].fd
        else:
            fd = Pointer(to=stream).unsafe_bitcast[OwnedReadHalf]()[].fd
        if case .some(rem) = rem_opt:
            if has_stop:
                return _recv_timeout_stoppable_fd(io, fd, buf, rem, stop_token)
            return io.io_recv_timeout(
                fd,
                buf.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin](),
                len(buf),
                rem,
            )
        if has_stop:
            return io.io_recv_stoppable(
                fd,
                buf.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin](),
                len(buf),
                stop_token,
            )
        return stream.read(io, buf)
    else:
        return stream.read(io, buf)


@inline(.always)
def _write_with_ctrl[
    S: AsyncWrite & Movable, I: Io
](
    mut stream: S,
    mut io: I,
    data: Span[UInt8, _],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> Int:
    if stop_token.stop_requested():
        raise IoError.STOPPED
    var rem_opt = _remaining_ns(io, deadline_ns)
    var has_stop = stop_token.stop_possible()
    comptime if S == TcpStream or S == OwnedWriteHalf:
        var fd: Int32
        comptime if S == TcpStream:
            fd = Pointer(to=stream).unsafe_bitcast[TcpStream]()[].fd
        else:
            fd = Pointer(to=stream).unsafe_bitcast[OwnedWriteHalf]()[].fd
        if case .some(rem) = rem_opt:
            if has_stop:
                return _send_timeout_stoppable_fd(io, fd, data, rem, stop_token)
            return io.io_send_timeout(
                fd,
                data.unsafe_ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUntrackedOrigin](),
                len(data),
                rem,
            )
        if has_stop:
            return io.io_send_stoppable(
                fd,
                data.unsafe_ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUntrackedOrigin](),
                len(data),
                stop_token,
            )
        return stream.write(io, data)
    else:
        return stream.write(io, data)


@inline(.always)
def _lock_split_mutex[
    I: Io
](
    mut io: I,
    mut mtx: LocalMutex,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> LocalMutexGuard:
    """Acquires `LocalMutex` while honoring both `deadline_ns` and `stop_token`.
    """
    if stop_token.stop_requested():
        raise IoError.STOPPED
    var rem_opt = _remaining_ns(io, deadline_ns)
    if case .some(var g) = mtx.try_lock_guard():
        return g^
    var has_stop = stop_token.stop_possible()
    if case .some(rem) = rem_opt:
        if has_stop:
            return io.async_op(
                WithStopToken(WithTimeout(mtx.lock(), rem), stop_token)
            )
        return io.async_op(WithTimeout(mtx.lock(), rem))
    if has_stop:
        return io.async_op(WithStopToken(mtx.lock(), stop_token))
    return io.async_op(mtx.lock())


# ===-----------------------------------------------------------------------===#
# TlsStream[S] (Layer-1 AsyncRead & AsyncWrite Over Any Transport)
# ===-----------------------------------------------------------------------===#


struct TlsStream[S: AsyncRead & AsyncWrite & Movable](
    AsyncRead,
    AsyncWrite,
    Deinitable where conforms_to(S, Deinitable) else (
        "Use `with tls^.closing(io) as s:` or `.close(io)` / `.abort(io)` on a"
        " `TlsStream` wrapping a linear transport"
    ),
    Movable,
):
    """Layer-1 FiberIo TLS 1.2/1.3 stream wrapping any `AsyncRead & AsyncWrite` transport.

    All memory BIO rings live behind `BIO*` inside `TlsSession`, keeping `TlsStream`
    compact with zero hot-path heap allocations (`alloc_spy == 0` in steady state).
    """

    comptime DEFAULT_CLOSE_NOTIFY_TIMEOUT: Duration = Duration.secs(5)
    comptime _WRITE_CHAIN_COALESCE_SIZE: Int = 16_384

    var stream: Self.S
    var session: TlsSession
    var io_timeout: Optional[Duration]
    var _flushing: Bool
    var _closed: Bool

    def __init__(
        out self,
        var stream: Self.S,
        var session: TlsSession,
        io_timeout: Optional[Duration] = None,
    ):
        self.stream = stream^
        self.session = session^
        self.io_timeout = io_timeout
        self._flushing = False
        self._closed = False

    def __init__(out self, *, deinit move: Self):
        self.stream = move.stream^
        self.session = move.session^
        self.io_timeout = move.io_timeout
        self._flushing = move._flushing
        self._closed = move._closed

    def __deinit__(deinit self) where conforms_to(Self.S, Deinitable):
        self.session.free_now()

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self.session.poisoned

    @inline(.always)
    def is_closed(self) -> Bool:
        return self._closed

    @inline(.always)
    def is_handshake_done(self) -> Bool:
        return self.session.handshake_done

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self.session.is_read_eof()

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated ALPN protocol without heap allocation."""
        guard case .some(alpn) = self.session.selected_alpn() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=alpn.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=alpn.byte_length(),
                )
            )
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated SNI hostname without heap allocation."""
        guard case .some(sni) = self.session.server_name() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=sni.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=sni.byte_length(),
                )
            )
        )

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        """Returns the negotiated TLS protocol version without heap allocation.
        """
        return self.session.protocol_version()

    @inline(.always)
    def is_resumed(self) -> Bool:
        """Returns `True` if this connection resumed a TLS session (zero alloc).
        """
        return self.session.is_resumed()

    @inline(.always)
    def fd(self) -> Int32 where Self.S == TcpStream:
        return Pointer(to=self.stream).unsafe_bitcast[TcpStream]()[].fd

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return (
            Pointer(to=self.stream).unsafe_bitcast[TcpStream]()[].peer_addr(io)
        )

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return (
            Pointer(to=self.stream).unsafe_bitcast[TcpStream]()[].local_addr(io)
        )

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        """Returns the last inline `TlsError` with zero heap allocations."""
        return self.session.last_tls_error()

    @inline(.never)
    def last_error_context(self, op: StaticString = "tls") -> TlsErrorContext:
        """Formats cold-path `TlsErrorContext` including `ERR_error_string_n`.
        """
        return self.session.last_error_context(op)

    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        return self.session.connection_info()

    @inline(.always)
    def get_ref(ref self) -> ref[self.stream] Self.S:
        return self.stream

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self.io_timeout = timeout

    def _flush_wbio[
        I: Io
    ](
        mut self,
        mut io: I,
        deadline_ns: Optional[UInt64] = None,
        stop_token: StopToken = StopToken(),
        poison_on_any_err: Bool = False,
    ) raises IoError -> Int:
        """Drains `net_bio` ciphertext to `self.stream` across `BIO_nread0` wraparound.
        """
        if self._flushing:
            return 0
        self._flushing = True
        var total_sent = 0
        try:
            while self.session.net_pending() > 0:
                var chunk = self.session.net_read_view()
                if len(chunk) == 0:
                    break
                var off = 0
                var chunk_len = len(chunk)
                while off < chunk_len:
                    var sub = chunk.unsafe_subspan(
                        offset=off, length=chunk_len - off
                    )
                    var n = _write_with_ctrl(
                        self.stream, io, sub, deadline_ns, stop_token
                    )
                    if n <= 0:
                        if total_sent > 0 or poison_on_any_err:
                            self.session.poisoned = True
                        self.session.last_write_err.set(
                            TlsError.from_io_error(IoError.EOF)
                        )
                        self.session._last_dir_is_write = True
                        self._flushing = False
                        raise IoError.EOF
                    self.session.net_read_commit(n)
                    off += n
                    total_sent += n
            self._flushing = False
            return total_sent
        except err:
            if total_sent > 0 or poison_on_any_err:
                self.session.poisoned = True
            self.session.last_write_err.set(TlsError.from_io_error(err))
            self.session._last_dir_is_write = True
            self._flushing = False
            raise err

    def handshake[I: Io](mut self, mut io: I) raises TlsError:
        var t = self.io_timeout
        self.handshake_with(io, t, StopToken())

    def handshake_with[
        I: Io
    ](
        mut self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises TlsError:
        """Drives the TLS handshake asynchronously with DST clock, timeout, and `StopToken`.
        """
        if self._closed:
            self.session.last_read_err.set(TlsError.CLOSED)
            raise TlsError.CLOSED
        if self.session.poisoned:
            self.session.last_read_err.set(TlsError.POISONED)
            raise TlsError.POISONED
        if self.session.handshake_done:
            return

        self.session.set_verify_time(_tls_wall_now_secs(io))
        var deadline_ns = _compute_deadline_ns(io, timeout)
        var any_sent = False
        var eof_signaled = False

        while True:
            if stop_token.stop_requested():
                if any_sent:
                    self.session.poisoned = True
                self.session.last_read_err.set(
                    TlsError.from_io_error(IoError.STOPPED)
                )
                raise TlsError.from_io_error(IoError.STOPPED)

            var step = self.session.handshake_step()

            if self.session.net_pending() > 0:
                try:
                    var flushed = self._flush_wbio(
                        io,
                        deadline_ns,
                        stop_token,
                        poison_on_any_err=any_sent,
                    )
                    if flushed > 0:
                        any_sent = True
                except err:
                    if any_sent:
                        self.session.poisoned = True
                    raise TlsError.from_io_error(rebind_var[IoError](err))

            if step.is_done():
                return

            if step.is_want_write():
                continue

            if step.is_want_read():
                var wview = self.session.net_write_view()
                if len(wview) == 0:
                    if any_sent:
                        self.session.poisoned = True
                    self.session.last_read_err.set(TlsError.OPENSSL_ERROR)
                    raise TlsError.OPENSSL_ERROR
                var n: Int
                try:
                    n = _read_with_ctrl(
                        self.stream, io, wview, deadline_ns, stop_token
                    )
                except err:
                    if any_sent:
                        self.session.poisoned = True
                    var mapped = TlsError.from_io_error(
                        rebind_var[IoError](err)
                    )
                    self.session.last_read_err.set(mapped)
                    self.session._last_dir_is_write = False
                    raise mapped
                if n > 0:
                    self.session.net_write_commit(n)
                    eof_signaled = False
                else:
                    if eof_signaled:
                        if any_sent:
                            self.session.poisoned = True
                        self.session.last_read_err.set(TlsError.UNEXPECTED_EOF)
                        self.session._last_dir_is_write = False
                        raise TlsError.UNEXPECTED_EOF
                    _ = self.session.signal_transport_eof()
                    eof_signaled = True
                continue

            if any_sent:
                self.session.poisoned = True
            raise step.error()

    # ===-------------------------------------------------------------------===#
    # AsyncRead & Timeout / StopToken Read Paths
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        var t = self.io_timeout
        return self.read_with(io, buf, t, StopToken())

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._closed:
            self.session.last_read_err.set(TlsError.CLOSED)
            self.session._last_dir_is_write = False
            raise IoError.BADF
        if self.session.poisoned:
            self.session.last_read_err.set(TlsError.POISONED)
            self.session._last_dir_is_write = False
            raise IoError.CONNABORTED
        if not self.session.handshake_done:
            self.session.last_read_err.set(TlsError.INVALID_CONFIG)
            self.session._last_dir_is_write = False
            raise IoError.INVAL
        if len(buf) == 0:
            return 0
        if self.session.read_eof:
            return 0

        var deadline_ns = _compute_deadline_ns(io, timeout)
        var eof_signaled = False

        while True:
            if stop_token.stop_requested():
                self.session.last_read_err.set(
                    TlsError.from_io_error(IoError.STOPPED)
                )
                self.session._last_dir_is_write = False
                raise IoError.STOPPED

            var step = self.session.read_plaintext(buf)
            var pending = self.session.net_pending()

            if step.is_error():
                var tls_err = step.error()
                var saved_err = self.session.last_read_err
                if tls_err == TlsError.UNEXPECTED_EOF:
                    self.session.last_read_err.set(TlsError.UNEXPECTED_EOF)
                    self.session._last_dir_is_write = False
                    raise IoError.CONNABORTED
                if pending > 0:
                    try:
                        _ = self._flush_wbio(io, deadline_ns, stop_token)
                    except _:
                        pass
                    self.session.last_read_err = saved_err
                    self.session._last_dir_is_write = False
                raise tls_err.to_io_error()

            if pending > 0 or step.is_want_write():
                _ = self._flush_wbio(io, deadline_ns, stop_token)

            if step.is_bytes():
                return step.bytes_count()
            if step.is_eof():
                return 0
            if step.is_want_write():
                continue

            if step.is_want_read():
                var wview = self.session.net_write_view()
                if len(wview) == 0:
                    self.session.last_read_err.set(TlsError.OPENSSL_ERROR)
                    self.session._last_dir_is_write = False
                    raise IoError.NO_BUFS
                var n: Int
                try:
                    n = _read_with_ctrl(
                        self.stream, io, wview, deadline_ns, stop_token
                    )
                except err:
                    self.session.last_read_err.set(TlsError.from_io_error(err))
                    self.session._last_dir_is_write = False
                    raise err
                if n > 0:
                    self.session.net_write_commit(n)
                    eof_signaled = False
                else:
                    if eof_signaled:
                        if self.session.ignore_unexpected_eof:
                            self.session.read_eof = True
                            return 0
                        self.session.last_read_err.set(TlsError.UNEXPECTED_EOF)
                        self.session._last_dir_is_write = False
                        raise IoError.CONNABORTED
                    _ = self.session.signal_transport_eof()
                    eof_signaled = True
                continue

            raise step.error().to_io_error()

    # ===-------------------------------------------------------------------===#
    # AsyncWrite, write_all, write_chain (BufChain Coalescing), & key_update
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        var t = self.io_timeout
        return self.write_with(io, data, t, StopToken())

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        var deadline_ns = _compute_deadline_ns(io, timeout)
        return self._write_with_deadline(io, data, deadline_ns, stop_token)

    def _write_with_deadline[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
    ) raises IoError -> Int:
        if self._closed or self.session.write_shutdown:
            self.session.last_write_err.set(TlsError.CLOSED)
            self.session._last_dir_is_write = True
            raise IoError.BADF
        if self.session.poisoned:
            self.session.last_write_err.set(TlsError.POISONED)
            self.session._last_dir_is_write = True
            raise IoError.CONNABORTED
        if not self.session.handshake_done:
            self.session.last_write_err.set(TlsError.INVALID_CONFIG)
            self.session._last_dir_is_write = True
            raise IoError.INVAL
        if len(data) == 0:
            return 0

        var eof_signaled = False
        while True:
            if stop_token.stop_requested():
                self.session.last_write_err.set(
                    TlsError.from_io_error(IoError.STOPPED)
                )
                self.session._last_dir_is_write = True
                raise IoError.STOPPED

            if self.session.net_pending() >= self.session.bio_buf_size:
                _ = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )

            var step = self.session.write_plaintext(data)
            if step.is_bytes():
                var written = step.bytes_count()
                _ = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                return written
            if step.is_want_write():
                _ = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                continue
            if step.is_want_read():
                _ = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                var wview = self.session.net_write_view()
                if len(wview) == 0:
                    self.session.last_write_err.set(TlsError.OPENSSL_ERROR)
                    self.session._last_dir_is_write = True
                    raise IoError.NO_BUFS
                var n: Int
                try:
                    n = _read_with_ctrl(
                        self.stream, io, wview, deadline_ns, stop_token
                    )
                except err:
                    self.session.last_write_err.set(TlsError.from_io_error(err))
                    self.session._last_dir_is_write = True
                    raise err
                if n > 0:
                    self.session.net_write_commit(n)
                    eof_signaled = False
                else:
                    if eof_signaled:
                        if self.session.ignore_unexpected_eof:
                            self.session.last_write_err.set(
                                TlsError.from_io_error(IoError.EOF)
                            )
                            self.session._last_dir_is_write = True
                            raise IoError.EOF
                        self.session.last_write_err.set(TlsError.UNEXPECTED_EOF)
                        self.session._last_dir_is_write = True
                        raise IoError.CONNABORTED
                    _ = self.session.signal_transport_eof()
                    eof_signaled = True
                continue
            raise step.error().to_io_error()

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        var eff_timeout = timeout if timeout else self.io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var off = 0
        var total = len(data)
        while off < total:
            try:
                var n = self._write_with_deadline(
                    io,
                    data.unsafe_subspan(offset=off, length=total - off),
                    deadline_ns,
                    stop_token,
                )
                if n == 0:
                    if off > 0:
                        self.session.poisoned = True
                    raise IoError.EOF
                off += n
            except err:
                if off > 0:
                    self.session.poisoned = True
                raise err

    def _write_chain_span[
        I: Io
    ](
        mut self,
        mut io: I,
        src: Span[UInt8, _],
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
        mut chain: BufChain,
        mut total_written: Int,
        mut any_flushed: Bool,
    ) raises IoError:
        var seg_off = 0
        var seg_len = len(src)
        var eof_signaled = False
        while seg_off < seg_len:
            if stop_token.stop_requested():
                if total_written > 0 or any_flushed:
                    self.session.poisoned = True
                self.session.last_write_err.set(
                    TlsError.from_io_error(IoError.STOPPED)
                )
                self.session._last_dir_is_write = True
                raise IoError.STOPPED
            var sub = src.unsafe_subspan(
                offset=seg_off, length=seg_len - seg_off
            )
            var step = self.session.write_plaintext(sub)
            if step.is_bytes():
                var w = step.bytes_count()
                seg_off += w
                total_written += w
                chain.advance(w)
                eof_signaled = False
            elif step.is_want_write():
                try:
                    var fl = self._flush_wbio(
                        io,
                        deadline_ns,
                        stop_token,
                        poison_on_any_err=(total_written > 0 or any_flushed),
                    )
                    if fl > 0:
                        any_flushed = True
                except err:
                    if total_written > 0 or any_flushed:
                        self.session.poisoned = True
                    raise err
            elif step.is_want_read():
                try:
                    var fl = self._flush_wbio(
                        io,
                        deadline_ns,
                        stop_token,
                        poison_on_any_err=(total_written > 0 or any_flushed),
                    )
                    if fl > 0:
                        any_flushed = True
                    var wview = self.session.net_write_view()
                    if len(wview) == 0:
                        raise IoError.NO_BUFS
                    var rn = _read_with_ctrl(
                        self.stream,
                        io,
                        wview,
                        deadline_ns,
                        stop_token,
                    )
                    if rn > 0:
                        self.session.net_write_commit(rn)
                        eof_signaled = False
                    else:
                        if eof_signaled:
                            raise IoError.CONNABORTED
                        _ = self.session.signal_transport_eof()
                        eof_signaled = True
                except err:
                    if total_written > 0 or any_flushed:
                        self.session.poisoned = True
                    raise err
            else:
                if total_written > 0 or any_flushed:
                    self.session.poisoned = True
                raise step.error().to_io_error()

    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        """Coalesces small adjacent `BufChain` segments into a 16 KiB stack buffer
        before `SSL_write` and flushes `wbio` once (zero heap allocs).
        """
        if self._closed or self.session.write_shutdown:
            self.session.last_write_err.set(TlsError.CLOSED)
            self.session._last_dir_is_write = True
            raise IoError.BADF
        if self.session.poisoned:
            self.session.last_write_err.set(TlsError.POISONED)
            self.session._last_dir_is_write = True
            raise IoError.CONNABORTED
        if not self.session.handshake_done:
            self.session.last_write_err.set(TlsError.INVALID_CONFIG)
            self.session._last_dir_is_write = True
            raise IoError.INVAL
        if chain.is_empty():
            return 0

        var eff_timeout = timeout if timeout else self.io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var total_written = 0
        var any_flushed = False
        var iovs = Array[iovec, 16](fill=iovec())
        var iov_ptr = Pointer(to=iovs[0]).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var stage = Array[UInt8, Self._WRITE_CHAIN_COALESCE_SIZE](
            uninitialized=True
        )
        var stage_ptr = Pointer(to=stage[0]).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

        while not chain.is_empty():
            var cnt = chain.fill_iovecs(iov_ptr, 16)
            if cnt == 0:
                break

            # Zero-copy fast path for a single segment
            if cnt == 1:
                var seg_len = Int(iovs[0].iov_len)
                if seg_len <= 0:
                    break
                guard case .some(base) = iovs[0].iov_base else:
                    break
                var seg_ptr = (
                    base.unsafe_bitcast[UInt8]()
                    .as_imm()
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )
                self._write_chain_span(
                    io,
                    Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=seg_ptr, length=seg_len
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                )
                continue

            var stage_len = 0
            var idx = 0
            while idx < cnt:
                var seg_len = Int(iovs[idx].iov_len)
                if seg_len <= 0:
                    idx += 1
                    continue
                guard case .some(base) = iovs[idx].iov_base else:
                    idx += 1
                    continue
                var seg_ptr = (
                    base.unsafe_bitcast[UInt8]()
                    .as_imm()
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )

                if (
                    stage_len == 0
                    and seg_len >= Self._WRITE_CHAIN_COALESCE_SIZE
                ):
                    # Large segment: encrypt directly with zero copy
                    self._write_chain_span(
                        io,
                        Span[UInt8, ImmUntrackedOrigin](
                            unsafe_ptr=seg_ptr, length=seg_len
                        ),
                        deadline_ns,
                        stop_token,
                        chain,
                        total_written,
                        any_flushed,
                    )
                    break

                if stage_len + seg_len <= Self._WRITE_CHAIN_COALESCE_SIZE:
                    unsafe_memcpy(
                        dest=stage_ptr.unsafe_offset(stage_len),
                        src=seg_ptr,
                        count=seg_len,
                    )
                    stage_len += seg_len
                    idx += 1
                    if stage_len == Self._WRITE_CHAIN_COALESCE_SIZE:
                        self._write_chain_span(
                            io,
                            Span[UInt8, ImmUntrackedOrigin](
                                unsafe_ptr=stage_ptr.as_imm(),
                                length=stage_len,
                            ),
                            deadline_ns,
                            stop_token,
                            chain,
                            total_written,
                            any_flushed,
                        )
                        stage_len = 0
                        break
                else:
                    var space = Self._WRITE_CHAIN_COALESCE_SIZE - stage_len
                    unsafe_memcpy(
                        dest=stage_ptr.unsafe_offset(stage_len),
                        src=seg_ptr,
                        count=space,
                    )
                    stage_len = Self._WRITE_CHAIN_COALESCE_SIZE
                    self._write_chain_span(
                        io,
                        Span[UInt8, ImmUntrackedOrigin](
                            unsafe_ptr=stage_ptr.as_imm(),
                            length=stage_len,
                        ),
                        deadline_ns,
                        stop_token,
                        chain,
                        total_written,
                        any_flushed,
                    )
                    stage_len = 0
                    break

            if stage_len > 0:
                self._write_chain_span(
                    io,
                    Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=stage_ptr.as_imm(),
                        length=stage_len,
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                )

        if self.session.net_pending() > 0:
            try:
                _ = self._flush_wbio(
                    io,
                    deadline_ns,
                    stop_token,
                    poison_on_any_err=(total_written > 0 or any_flushed),
                )
            except err:
                if total_written > 0 or any_flushed:
                    self.session.poisoned = True
                raise err
        return total_written

    def flush[I: Io](mut self, mut io: I) raises IoError:
        if self._closed:
            raise IoError.BADF
        if self.session.poisoned:
            raise IoError.CONNABORTED
        var deadline_ns = _compute_deadline_ns(io, self.io_timeout)
        _ = self._flush_wbio(io, deadline_ns, StopToken())
        self.stream.flush(io)

    def key_update[
        I: Io
    ](mut self, mut io: I, request_peer_update: Bool = True) raises TlsError:
        """Sends a TLS 1.3 `KeyUpdate` control record and flushes `wbio -> S`.
        """
        if self._closed:
            raise TlsError.CLOSED
        if self.session.poisoned:
            raise TlsError.POISONED
        self.session.key_update(request_peer_update)
        var deadline_ns = _compute_deadline_ns(io, self.io_timeout)
        try:
            _ = self._flush_wbio(
                io, deadline_ns, StopToken(), poison_on_any_err=True
            )
        except err:
            raise TlsError.from_io_error(err)

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        if self._closed:
            raise IoError.BADF
        if self.session.poisoned:
            raise IoError.CONNABORTED
        var deadline_ns = _compute_deadline_ns(io, self.io_timeout)
        if not self.session.write_shutdown:
            while True:
                var step = self.session.shutdown_step()
                if self.session.net_pending() > 0:
                    _ = self._flush_wbio(io, deadline_ns, StopToken())
                if step.is_done() or step.is_want_read():
                    break
                if step.is_want_write():
                    continue
                raise step.error().to_io_error()
        self.stream.shutdown_write(io)

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        close_timeout: Optional[Duration] = None,
    ) raises IoError:
        """Sends TLS `close_notify`, optionally awaits peer `close_notify`, and closes `S`.
        """
        var first_err: Optional[IoError] = None
        if not self._closed:
            if not self.session.poisoned and self.session.handshake_done:
                var eff_timeout = (
                    close_timeout if close_timeout else self.io_timeout
                )
                if self.session.wait_for_peer_close_notify and not eff_timeout:
                    eff_timeout = Optional(Self.DEFAULT_CLOSE_NOTIFY_TIMEOUT)
                var deadline_ns = _compute_deadline_ns(io, eff_timeout)
                var sent_shut_wr = False
                try:
                    var done_bidir = False
                    while not done_bidir:
                        var step = self.session.shutdown_step()
                        if self.session.net_pending() > 0:
                            _ = self._flush_wbio(io, deadline_ns, StopToken())
                        if step.is_done():
                            done_bidir = True
                        elif step.is_want_write():
                            continue
                        elif step.is_want_read():
                            if not sent_shut_wr:
                                sent_shut_wr = True
                                try:
                                    self.stream.shutdown_write(io)
                                except:
                                    pass
                            if not self.session.wait_for_peer_close_notify:
                                break
                            var wview = self.session.net_write_view()
                            if len(wview) == 0:
                                break
                            var rn = _read_with_ctrl(
                                self.stream, io, wview, deadline_ns, StopToken()
                            )
                            if rn > 0:
                                self.session.net_write_commit(rn)
                            else:
                                _ = self.session.signal_transport_eof()
                                break
                        else:
                            raise step.error().to_io_error()
                except err:
                    first_err = Optional(err)
                if not sent_shut_wr:
                    try:
                        self.stream.shutdown_write(io)
                    except:
                        pass
            try:
                _close_underlying_stream(self.stream^, io)
            except err2:
                if not first_err:
                    first_err = Optional(err2)
        else:
            _drop_mov(self.stream^)
        self.session.free_now()
        if case .some(e) = first_err:
            raise e

    def abort[I: Io](deinit self, mut io: I):
        """Immediately frees TLS state and closes `S` without sending `close_notify`.
        """
        self.session.poisoned = True
        self.session.free_now()
        _abort_underlying_stream(self.stream^, io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingTlsStream[
        io_origin=io_origin, S=Self.S, I=I
    ]:
        return ClosingTlsStream[io_origin=io_origin, S=Self.S, I=I](self^, io)

    # ===-------------------------------------------------------------------===#
    # Post-Handshake Full-Duplex Split (`into_split`)
    # ===-------------------------------------------------------------------===#

    def into_split(
        deinit self,
    ) raises TlsError -> Tuple[
        TlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
        TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
    ] where Self.S == TcpStream and not conforms_to(Self.S, SplittableStream):
        """Splits a post-handshake `TlsStream[TcpStream]` into concurrent read/write halves.
        """
        if self._closed:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.CLOSED
        if self.session.poisoned:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.POISONED
        if not self.session.handshake_done:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.INVALID_CONFIG
        var tcp = rebind_var[TcpStream](self.stream^)
        var r_half, w_half = tcp^.into_split()
        return _make_tls_split_halves(
            self.session^, r_half^, w_half^, self.io_timeout
        )

    def into_split(
        deinit self,
    ) raises TlsError -> Tuple[
        TlsReadHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
        TlsWriteHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
    ] where (conforms_to(Self.S, SplittableStream) and Self.S != TcpStream):
        """Splits a post-handshake `TlsStream` wrapping a `SplittableStream`."""
        if self._closed:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.CLOSED
        if self.session.poisoned:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.POISONED
        if not self.session.handshake_done:
            self.session.free_now()
            _drop_mov(self.stream^)
            raise TlsError.INVALID_CONFIG
        var spl = rebind_var[downcast[Self.S, SplittableStream]](self.stream^)
        var r_half, w_half = spl^.into_split()
        return _make_tls_split_halves(
            self.session^, r_half^, w_half^, self.io_timeout
        )


# ===-----------------------------------------------------------------------===#
# TlsStreamHandle & Linear ClosingTlsStream
# ===-----------------------------------------------------------------------===#


struct TlsStreamHandle[S: AsyncRead & AsyncWrite & Movable, origin: MutOrigin](
    TrivialRegisterPassable
):
    """Zero-cost 8-byte `[]`-free forwarding view over a guarded `TlsStream[S]`.
    """

    var _ptr: MutPointer[TlsStream[Self.S], Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[TlsStream[Self.S], Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] TlsStream[Self.S]:
        return self._ptr[]

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._ptr[].last_tls_error()

    @inline(.never)
    def last_error_context(self, op: StaticString = "tls") -> TlsErrorContext:
        return self._ptr[].last_error_context(op)

    @inline(.always)
    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        return self._ptr[].connection_info()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self._ptr[].is_read_eof()

    @inline(.always)
    def selected_alpn(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].selected_alpn()

    @inline(.always)
    def server_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].server_name()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def set_io_timeout(self, timeout: Optional[Duration]):
        self._ptr[].set_io_timeout(timeout)

    @inline(.always)
    def fd(self) -> Int32 where Self.S == TcpStream:
        return self._ptr[].fd()

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return self._ptr[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return self._ptr[].local_addr(io)

    @inline(.always)
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)

    @inline(.always)
    def read_with[
        I: Io
    ](
        self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].read_with(io, buf, timeout, stop_token)

    @inline(.always)
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._ptr[].write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](self, mut io: I) raises IoError:
        self._ptr[].flush(io)

    @inline(.always)
    def key_update[
        I: Io
    ](self, mut io: I, request_peer_update: Bool = True) raises TlsError:
        self._ptr[].key_update(io, request_peer_update)

    @inline(.always)
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingTlsStream[
    io_origin: MutOrigin,
    //,
    S: AsyncRead & AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingTlsStream must be consumed via `with tls^.closing(io) as s:`,"
        " `.close()`, or `.abort()`"
    ),
    Movable,
):
    """Linear (`not Deinitable`) guard ensuring deterministic TLS shutdown and FD close.
    """

    var stream: TlsStream[Self.S]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var stream: TlsStream[Self.S],
        ref[Self.io_origin] io: Self.I,
    ):
        self.stream = stream^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> TlsStreamHandle[Self.S, origin_of(self.stream)] __accesses(
        none Self.io_origin
    ):
        return TlsStreamHandle[Self.S, origin_of(self.stream)](
            Pointer(to=self.stream)
        )

    @inline(.always)
    def close(
        deinit self, close_timeout: Optional[Duration] = None
    ) raises IoError:
        self.stream^.close(self._io[], close_timeout)

    @inline(.always)
    def abort(deinit self):
        self.stream^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.stream.is_poisoned():
            self.stream^.abort(self._io[])
        else:
            try:
                self.stream^.close(self._io[])
            except:
                pass


# ===-----------------------------------------------------------------------===#
# Full-Duplex Split (`_TlsSplitCore`, `TlsReadHalf`, `TlsWriteHalf`)
# ===-----------------------------------------------------------------------===#


struct _TlsSplitCore[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    Deinitable, not Movable
):
    """Shared refcounted state coordinating concurrent `TlsReadHalf` and `TlsWriteHalf`.

    `write_flush_mutex` serializes `wbio -> write_half` flushes between
    `TlsWriteHalf` and `TlsReadHalf`-emitted control records (e.g. TLS 1.3
    `KeyUpdate` responses) without ever holding locks across `read_half.read()`.
    """

    var refs: Atomic[UInt8]
    var session: TlsSession
    var read_half: MaybeUninit[Self.R]
    var write_half: MaybeUninit[Self.W]
    var has_read_half: Bool
    var has_write_half: Bool
    var write_flush_mutex: LocalMutex
    var read_half_mutex: LocalMutex
    var io_timeout: Optional[Duration]
    var poisoned: Bool
    var write_closed: Bool
    var read_closed: Bool
    var _flushing: Bool
    var ssl_write_in_progress: Bool
    var rbio_gen: UInt64

    def __init__(
        out self,
        var session: TlsSession,
        var read_half: Self.R,
        var write_half: Self.W,
        io_timeout: Optional[Duration],
    ):
        self.refs = Atomic[UInt8](UInt8(2))
        self.session = session^
        self.read_half = MaybeUninit[Self.R](read_half^)
        self.write_half = MaybeUninit[Self.W](write_half^)
        self.has_read_half = True
        self.has_write_half = True
        self.write_flush_mutex = LocalMutex()
        self.read_half_mutex = LocalMutex()
        self.io_timeout = io_timeout
        self.poisoned = False
        self.write_closed = False
        self.read_closed = False
        self._flushing = False
        self.ssl_write_in_progress = False
        self.rbio_gen = UInt64(0)

    def __deinit__(deinit self):
        if self.has_read_half:
            comptime if conforms_to(Self.R, Deinitable):
                self.read_half.unsafe_ptr().unsafe_bitcast[
                    downcast[Self.R, Deinitable]
                ]().unsafe_deinit_pointee()
        if self.has_write_half:
            comptime if conforms_to(Self.W, Deinitable):
                self.write_half.unsafe_ptr().unsafe_bitcast[
                    downcast[Self.W, Deinitable]
                ]().unsafe_deinit_pointee()
        forget_deinit(self.read_half^)
        forget_deinit(self.write_half^)


@inline(.always)
def _release_split_core_ref[
    R: AsyncRead & Movable, W: AsyncWrite & Movable
](core: Optional[MutPointer[_TlsSplitCore[R, W], MutUntrackedOrigin]]):
    if case .some(cp) = core:
        if cp[].refs.fetch_sub[ordering=.acquire_release](UInt8(1)) == UInt8(1):
            cp[].session.free_now()
            _free_tls_split_core(cp)


@inline(.always)
def _free_tls_split_core[
    R: AsyncRead & Movable, W: AsyncWrite & Movable
](ptr: MutPointer[_TlsSplitCore[R, W], MutUntrackedOrigin]):
    ptr.unsafe_deinit_pointee()
    dealloc(
        ThinAllocation[_TlsSplitCore[R, W]](
            unsafe_owned_ptr=ptr
        ).unsafe_with_layout(Layout[_TlsSplitCore[R, W]].single())
    )


def _make_tls_split_halves[
    R: AsyncRead & Movable, W: AsyncWrite & Movable
](
    var session: TlsSession,
    var read_half: R,
    var write_half: W,
    io_timeout: Optional[Duration],
) -> Tuple[TlsReadHalf[R, W], TlsWriteHalf[R, W]]:
    var layout = Layout[_TlsSplitCore[R, W]].single()
    var mem = alloc(layout)
    var cp = mem^.into_thin().unsafe_leak()

    var r_holder = MaybeUninit[R](read_half^)
    var w_holder = MaybeUninit[W](write_half^)
    var rp = r_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()
    var wp = w_holder.unsafe_ptr().unsafe_origin_cast[MutUntrackedOrigin]()

    def _init_refs() -> Atomic[UInt8]:
        return Atomic[UInt8](UInt8(2))

    def _init_mtx() -> LocalMutex:
        return LocalMutex()

    def _init_r() {imm rp} -> MaybeUninit[R]:
        return MaybeUninit[R](rp.unsafe_take_pointee())

    def _init_w() {imm wp} -> MaybeUninit[W]:
        return MaybeUninit[W](wp.unsafe_take_pointee())

    Pointer(to=cp[].refs).unsafe_write(init_with=_init_refs)
    Pointer(to=cp[].session).unsafe_write(session^)
    Pointer(to=cp[].read_half).unsafe_write(init_with=_init_r)
    Pointer(to=cp[].write_half).unsafe_write(init_with=_init_w)
    forget_deinit(r_holder^)
    forget_deinit(w_holder^)
    cp[].has_read_half = True
    cp[].has_write_half = True
    Pointer(to=cp[].write_flush_mutex).unsafe_write(init_with=_init_mtx)
    Pointer(to=cp[].read_half_mutex).unsafe_write(init_with=_init_mtx)
    Pointer(to=cp[].io_timeout).unsafe_write(io_timeout)
    cp[].poisoned = False
    cp[].write_closed = False
    cp[].read_closed = False
    cp[]._flushing = False
    cp[].ssl_write_in_progress = False
    cp[].rbio_gen = UInt64(0)

    return (TlsReadHalf[R, W](Optional(cp)), TlsWriteHalf[R, W](Optional(cp)))


def _flush_split_wbio_locked[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, I: Io
](
    cp: MutPointer[_TlsSplitCore[R, W], MutUntrackedOrigin],
    mut io: I,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
    poison_on_any_err: Bool = False,
    discard_if_write_closed: Bool = False,
) raises IoError -> Int:
    """Flushes `wbio -> write_half` while `cp[].write_flush_mutex` is held."""
    if cp[]._flushing:
        return 0
    if cp[].write_closed or not cp[].has_write_half:
        if discard_if_write_closed:
            while cp[].session.net_pending() > 0:
                var chunk = cp[].session.net_read_view()
                if len(chunk) == 0:
                    break
                cp[].session.net_read_commit(len(chunk))
            return 0
        if cp[].write_closed:
            raise IoError.PIPE
        if cp[].session.net_pending() > 0:
            raise IoError.BADF
        return 0

    cp[]._flushing = True
    var total_sent = 0
    try:
        while cp[].session.net_pending() > 0:
            var chunk = cp[].session.net_read_view()
            if len(chunk) == 0:
                break
            var off = 0
            var chunk_len = len(chunk)
            while off < chunk_len:
                var sub = chunk.unsafe_subspan(
                    offset=off, length=chunk_len - off
                )
                var n = _write_with_ctrl(
                    cp[].write_half.unsafe_ptr()[],
                    io,
                    sub,
                    deadline_ns,
                    stop_token,
                )
                if n <= 0:
                    if total_sent > 0 or poison_on_any_err:
                        cp[].poisoned = True
                        cp[].session.poisoned = True
                    cp[]._flushing = False
                    raise IoError.EOF
                cp[].session.net_read_commit(n)
                off += n
                total_sent += n
        cp[]._flushing = False
        return total_sent
    except err:
        if total_sent > 0 or poison_on_any_err:
            cp[].poisoned = True
            cp[].session.poisoned = True
        cp[]._flushing = False
        raise err


struct TlsReadHalf[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    AsyncRead,
    Deinitable where (
        conforms_to(R, Deinitable) and conforms_to(W, Deinitable)
    ) else (
        "Use `with rd^.closing(io) as r:` or `.close(io)` / `.abort(io)` on a"
        " `TlsReadHalf` wrapping a linear transport"
    ),
    Movable,
):
    """Independent read half of a split `TlsStream`, never stalling behind `TlsWriteHalf` reads/writes.
    """

    var _core: Optional[
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
    ]
    var _last_err: TlsLastError

    @inline(.always)
    def __init__(
        out self,
        core: Optional[
            MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
        ],
    ):
        self._core = core
        self._last_err = TlsLastError()

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._core = move._core
        self._last_err = move._last_err

    def __deinit__(
        deinit self,
    ) where conforms_to(Self.R, Deinitable) and conforms_to(Self.W, Deinitable):
        _release_split_core_ref(self._core)

    @inline(.always)
    def _drop_core_ref(deinit self):
        _release_split_core_ref(self._core)

    @inline(.always)
    def _take_core(
        deinit self,
    ) -> Optional[
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
    ]:
        return self._core

    @inline(.always)
    def is_peer_of(self, other: TlsWriteHalf[Self.R, Self.W]) -> Bool:
        if case .some(a) = self._core:
            if case .some(b) = other._core:
                return Int(a) == Int(b)
        return False

    @inline(.always)
    def is_poisoned(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].poisoned or cp[].session.poisoned
        return False

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._last_err.tls_err

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_read"
    ) -> TlsErrorContext:
        if case .some(cp) = self._core:
            return cp[].session._backend.error_context(
                self._last_err.tls_err,
                op,
                self._last_err.ossl_err,
                self._last_err.verify_code,
            )
        return self._last_err.context(op)

    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        guard case .some(cp) = self._core else:
            raise TlsError.CLOSED
        return cp[].session.connection_info()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_read_eof()
        return True

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        guard case .some(alpn) = cp.as_imm()[].session.selected_alpn() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=alpn.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=alpn.byte_length(),
                )
            )
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        guard case .some(sni) = cp.as_imm()[].session.server_name() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=sni.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=sni.byte_length(),
                )
            )
        )

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_resumed()
        return False

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        if case .some(cp) = self._core:
            cp[].io_timeout = timeout

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        if case .some(cp) = self._core:
            if cp[].has_read_half:
                return (
                    cp[]
                    .read_half.unsafe_ptr()
                    .unsafe_bitcast[OwnedReadHalf]()[]
                    .fd
                )
        return Int32(-1)

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        guard case .some(cp) = self._core else:
            raise IoError.BADF
        if not cp[].has_read_half:
            raise IoError.BADF
        return (
            cp[]
            .read_half.unsafe_ptr()
            .unsafe_bitcast[OwnedReadHalf]()[]
            .peer_addr(io)
        )

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        guard case .some(cp) = self._core else:
            raise IoError.BADF
        if not cp[].has_read_half:
            raise IoError.BADF
        return (
            cp[]
            .read_half.unsafe_ptr()
            .unsafe_bitcast[OwnedReadHalf]()[]
            .local_addr(io)
        )

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        var tout: Optional[Duration] = None
        if case .some(cp) = self._core:
            tout = cp[].io_timeout
        return self.read_with(io, buf, tout, StopToken())

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        guard case .some(cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        if cp[].poisoned or cp[].session.poisoned:
            self._last_err.set(TlsError.POISONED)
            raise IoError.CONNABORTED
        if cp[].read_closed or not cp[].has_read_half:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        if len(buf) == 0:
            return 0
        if cp[].session.read_eof:
            return 0

        var deadline_ns = _compute_deadline_ns(io, timeout)
        var eof_signaled = False

        while True:
            if stop_token.stop_requested():
                self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
                raise IoError.STOPPED

            if cp[].poisoned or cp[].session.poisoned:
                self._last_err.set(TlsError.POISONED)
                raise IoError.CONNABORTED

            # If TlsWriteHalf is suspended mid-WANT_WRITE retry on SSL*, wait for
            # write_flush_mutex before calling SSL_read so we never corrupt SSL*
            # retry state (SSL_R_BAD_WRITE_RETRY). Drop immediately before socket reads.
            if cp[].ssl_write_in_progress:
                try:
                    var sync_guard = _lock_split_mutex(
                        io, cp[].write_flush_mutex, deadline_ns, stop_token
                    )
                    _ = sync_guard^
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                if cp[].poisoned or cp[].session.poisoned:
                    self._last_err.set(TlsError.POISONED)
                    raise IoError.CONNABORTED

            var pending_before = cp[].session.net_pending()
            var step = cp[].session.read_plaintext(buf)
            var pending_after = cp[].session.net_pending()

            if step.is_error():
                var tls_err = step.error()
                var saved_err = cp[].session.last_read_err
                if tls_err == TlsError.UNEXPECTED_EOF:
                    cp[].session.last_read_err.set(TlsError.UNEXPECTED_EOF)
                    self._last_err.set(TlsError.UNEXPECTED_EOF)
                    raise IoError.CONNABORTED
                if pending_after > pending_before:
                    try:
                        var mtx_guard = _lock_split_mutex(
                            io,
                            cp[].write_flush_mutex,
                            deadline_ns,
                            stop_token,
                        )
                        if not cp[].poisoned and not cp[].session.poisoned:
                            _ = _flush_split_wbio_locked(
                                cp,
                                io,
                                deadline_ns,
                                stop_token,
                                discard_if_write_closed=True,
                            )
                        _ = mtx_guard^
                    except _:
                        pass
                    cp[].session.last_read_err = saved_err
                self._last_err = saved_err
                raise tls_err.to_io_error()

            # Acquire `write_flush_mutex` ONLY if `SSL_read` itself emitted control
            # records (e.g. TLS 1.3 KeyUpdate / alert) or hit SSL_ERROR_WANT_WRITE.
            if pending_after > pending_before or step.is_want_write():
                var mtx_guard: LocalMutexGuard
                try:
                    mtx_guard = _lock_split_mutex(
                        io, cp[].write_flush_mutex, deadline_ns, stop_token
                    )
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                if cp[].poisoned or cp[].session.poisoned:
                    self._last_err.set(TlsError.POISONED)
                    raise IoError.CONNABORTED
                try:
                    _ = _flush_split_wbio_locked(
                        cp,
                        io,
                        deadline_ns,
                        stop_token,
                        discard_if_write_closed=(not step.is_want_write()),
                    )
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                _ = mtx_guard^

            if step.is_bytes():
                self._last_err.clear()
                return step.bytes_count()
            if step.is_eof():
                self._last_err.clear()
                return 0
            if step.is_want_write():
                continue

            if step.is_want_read():
                # Never hold `write_flush_mutex` across `read_half.read` yields!
                # Coordinate only `read_half_mutex` so concurrent TlsWriteHalf
                # WANT_READ waits on us instead of issuing a second recv on fd.
                var r_guard: LocalMutexGuard
                try:
                    r_guard = _lock_split_mutex(
                        io, cp[].read_half_mutex, deadline_ns, stop_token
                    )
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                if cp[].poisoned or cp[].session.poisoned:
                    self._last_err.set(TlsError.POISONED)
                    raise IoError.CONNABORTED
                if cp[].read_closed or not cp[].has_read_half:
                    self._last_err.set(TlsError.CLOSED)
                    raise IoError.BADF
                var wview = cp[].session.net_write_view()
                if len(wview) == 0:
                    self._last_err.set(TlsError.OPENSSL_ERROR)
                    raise IoError.NO_BUFS
                var n: Int
                try:
                    n = _read_with_ctrl(
                        cp[].read_half.unsafe_ptr()[],
                        io,
                        wview,
                        deadline_ns,
                        stop_token,
                    )
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                if n > 0:
                    cp[].session.net_write_commit(n)
                    cp[].rbio_gen += UInt64(1)
                    eof_signaled = False
                else:
                    if eof_signaled:
                        if cp[].session.ignore_unexpected_eof:
                            cp[].session.read_eof = True
                            self._last_err.clear()
                            _ = r_guard^
                            return 0
                        self._last_err.set(TlsError.UNEXPECTED_EOF)
                        _ = r_guard^
                        raise IoError.CONNABORTED
                    _ = cp[].session.signal_transport_eof()
                    cp[].rbio_gen += UInt64(1)
                    eof_signaled = True
                _ = r_guard^
                continue

            self._last_err = cp[].session.last_read_err
            raise step.error().to_io_error()

    def reunite(
        deinit self, var write_half: TlsWriteHalf[Self.R, Self.W]
    ) raises TlsError -> TlsStream[TcpStream] where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        """Reunites matching split TLS halves back into a `TlsStream[TcpStream]`.
        """
        var peer_ok = self.is_peer_of(write_half)
        var w_core = write_half^._take_core()
        if not peer_ok:
            _release_split_core_ref(self._core)
            _release_split_core_ref(w_core)
            raise TlsError.NOT_SPLITTABLE
        guard case .some(var cp) = self._core else:
            _release_split_core_ref(w_core)
            raise TlsError.CLOSED
        if (
            cp[].read_closed
            or cp[].write_closed
            or not cp[].has_read_half
            or not cp[].has_write_half
        ):
            _release_split_core_ref(self._core)
            _release_split_core_ref(w_core)
            raise TlsError.CLOSED

        cp[].has_read_half = False
        cp[].has_write_half = False
        var rh = rebind_var[OwnedReadHalf](
            cp[].read_half.unsafe_ptr().unsafe_take_pointee()
        )
        var wh = rebind_var[OwnedWriteHalf](
            cp[].write_half.unsafe_ptr().unsafe_take_pointee()
        )
        var tcp: TcpStream
        try:
            tcp = rh^.reunite(wh^)
        except err:
            cp[].session.free_now()
            _free_tls_split_core(cp)
            raise TlsError.from_io_error(rebind_var[IoError](err))

        var sess = Pointer(to=cp[].session).unsafe_take_pointee()
        if cp[].poisoned:
            sess.poisoned = True
        var io_tout = cp[].io_timeout
        Pointer(to=cp[].write_flush_mutex).unsafe_deinit_pointee()
        Pointer(to=cp[].read_half_mutex).unsafe_deinit_pointee()
        Pointer(to=cp[].refs).unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[_TlsSplitCore[Self.R, Self.W]](
                unsafe_owned_ptr=cp
            ).unsafe_with_layout(Layout[_TlsSplitCore[Self.R, Self.W]].single())
        )
        return TlsStream[TcpStream](tcp^, sess^, io_tout)

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if case .some(cp) = self._core:
            var close_err: Optional[IoError] = None
            cp[].read_closed = True
            if cp[].has_read_half:
                cp[].has_read_half = False
                var rh = cp[].read_half.unsafe_ptr().unsafe_take_pointee()
                try:
                    _close_read_half(rh^, io)
                except err:
                    close_err = Optional(rebind_var[IoError](err))
            if cp[].refs.fetch_sub[ordering=.acquire_release](
                UInt8(1)
            ) == UInt8(1):
                if cp[].has_write_half:
                    cp[].has_write_half = False
                    var wh = cp[].write_half.unsafe_ptr().unsafe_take_pointee()
                    try:
                        _close_write_half(wh^, io)
                    except err2:
                        if not close_err:
                            close_err = Optional(rebind_var[IoError](err2))
                cp[].session.free_now()
                _free_tls_split_core(cp)
            if case .some(e) = close_err:
                raise e

    def abort[I: Io](deinit self, mut io: I):
        if case .some(cp) = self._core:
            cp[].read_closed = True
            cp[].poisoned = True
            cp[].session.poisoned = True
            if cp[].has_read_half:
                cp[].has_read_half = False
                var rh = cp[].read_half.unsafe_ptr().unsafe_take_pointee()
                try:
                    _close_read_half(rh^, io)
                except:
                    pass
            if cp[].refs.fetch_sub[ordering=.acquire_release](
                UInt8(1)
            ) == UInt8(1):
                if cp[].has_write_half:
                    cp[].has_write_half = False
                    var wh = cp[].write_half.unsafe_ptr().unsafe_take_pointee()
                    try:
                        _close_write_half(wh^, io)
                    except:
                        pass
                cp[].session.free_now()
                _free_tls_split_core(cp)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingTlsReadHalf[
        io_origin=io_origin, R=Self.R, W=Self.W, I=I
    ]:
        return ClosingTlsReadHalf[io_origin=io_origin, R=Self.R, W=Self.W, I=I](
            self^, io
        )


struct TlsWriteHalf[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    AsyncWrite,
    Deinitable where (
        conforms_to(R, Deinitable) and conforms_to(W, Deinitable)
    ) else (
        "Use `with wr^.closing(io) as w:` or `.close(io)` / `.abort(io)` on a"
        " `TlsWriteHalf` wrapping a linear transport"
    ),
    Movable,
):
    """Independent write half of a split `TlsStream`, serializing `wbio -> write_half` via `LocalMutex`.
    """

    comptime _WRITE_CHAIN_COALESCE_SIZE: Int = 16_384

    var _core: Optional[
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
    ]
    var _last_err: TlsLastError

    @inline(.always)
    def __init__(
        out self,
        core: Optional[
            MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
        ],
    ):
        self._core = core
        self._last_err = TlsLastError()

    @inline(.always)
    def __init__(out self, *, deinit move: Self):
        self._core = move._core
        self._last_err = move._last_err

    def __deinit__(
        deinit self,
    ) where conforms_to(Self.R, Deinitable) and conforms_to(Self.W, Deinitable):
        _release_split_core_ref(self._core)

    @inline(.always)
    def _drop_core_ref(deinit self):
        _release_split_core_ref(self._core)

    @inline(.always)
    def _take_core(
        deinit self,
    ) -> Optional[
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin]
    ]:
        return self._core

    @inline(.always)
    def is_peer_of(self, other: TlsReadHalf[Self.R, Self.W]) -> Bool:
        if case .some(a) = self._core:
            if case .some(b) = other._core:
                return Int(a) == Int(b)
        return False

    @inline(.always)
    def is_poisoned(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].poisoned or cp[].session.poisoned
        return False

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._last_err.tls_err

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_write"
    ) -> TlsErrorContext:
        if case .some(cp) = self._core:
            return cp[].session._backend.error_context(
                self._last_err.tls_err,
                op,
                self._last_err.ossl_err,
                self._last_err.verify_code,
            )
        return self._last_err.context(op)

    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        guard case .some(cp) = self._core else:
            raise TlsError.CLOSED
        return cp[].session.connection_info()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_read_eof()
        return True

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        guard case .some(alpn) = cp.as_imm()[].session.selected_alpn() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=alpn.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=alpn.byte_length(),
                )
            )
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        guard case .some(sni) = cp.as_imm()[].session.server_name() else:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=sni.as_bytes()
                    .unsafe_ptr()
                    .unsafe_origin_cast[self_life](),
                    length=sni.byte_length(),
                )
            )
        )

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_resumed()
        return False

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        if case .some(cp) = self._core:
            cp[].io_timeout = timeout

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        if case .some(cp) = self._core:
            if cp[].has_write_half:
                return (
                    cp[]
                    .write_half.unsafe_ptr()
                    .unsafe_bitcast[OwnedWriteHalf]()[]
                    .fd
                )
        return Int32(-1)

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        guard case .some(cp) = self._core else:
            raise IoError.BADF
        if not cp[].has_write_half:
            raise IoError.BADF
        return (
            cp[]
            .write_half.unsafe_ptr()
            .unsafe_bitcast[OwnedWriteHalf]()[]
            .peer_addr(io)
        )

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        guard case .some(cp) = self._core else:
            raise IoError.BADF
        if not cp[].has_write_half:
            raise IoError.BADF
        return (
            cp[]
            .write_half.unsafe_ptr()
            .unsafe_bitcast[OwnedWriteHalf]()[]
            .local_addr(io)
        )

    def _pump_split_want_read[
        I: Io
    ](
        mut self,
        cp: MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin],
        mut io: I,
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
        mut eof_signaled: Bool,
    ) raises IoError:
        """Waits for or reads incoming ciphertext into `rbio` without holding `write_flush_mutex`.
        """
        var observed_gen = cp[].rbio_gen
        var r_guard = _lock_split_mutex(
            io, cp[].read_half_mutex, deadline_ns, stop_token
        )
        if cp[].poisoned or cp[].session.poisoned:
            _ = r_guard^
            raise IoError.CONNABORTED
        if cp[].rbio_gen != observed_gen:
            _ = r_guard^
            return
        if cp[].read_closed or not cp[].has_read_half:
            _ = r_guard^
            raise IoError.CONNABORTED
        var wview = cp[].session.net_write_view()
        if len(wview) == 0:
            _ = r_guard^
            raise IoError.NO_BUFS
        var rn = _read_with_ctrl(
            cp[].read_half.unsafe_ptr()[],
            io,
            wview,
            deadline_ns,
            stop_token,
        )
        if rn > 0:
            cp[].session.net_write_commit(rn)
            cp[].rbio_gen += UInt64(1)
            eof_signaled = False
        else:
            if eof_signaled:
                _ = r_guard^
                if cp[].session.ignore_unexpected_eof:
                    raise IoError.EOF
                raise IoError.CONNABORTED
            _ = cp[].session.signal_transport_eof()
            cp[].rbio_gen += UInt64(1)
            eof_signaled = True
        _ = r_guard^

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        var tout: Optional[Duration] = None
        if case .some(cp) = self._core:
            tout = cp[].io_timeout
        return self.write_with(io, data, tout, StopToken())

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        var deadline_ns = _compute_deadline_ns(io, timeout)
        return self._write_with_deadline(io, data, deadline_ns, stop_token)

    def _write_with_deadline[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
    ) raises IoError -> Int:
        guard case .some(var cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        if len(data) == 0:
            return 0
        if stop_token.stop_requested():
            self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
            raise IoError.STOPPED

        var eof_signaled = False
        while True:
            var mtx_guard: LocalMutexGuard
            try:
                mtx_guard = _lock_split_mutex(
                    io, cp[].write_flush_mutex, deadline_ns, stop_token
                )
            except err:
                self._last_err.set(TlsError.from_io_error(err))
                raise err

            if stop_token.stop_requested():
                self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
                _ = mtx_guard^
                raise IoError.STOPPED

            if cp[].poisoned or cp[].session.poisoned:
                self._last_err.set(TlsError.POISONED)
                _ = mtx_guard^
                raise IoError.CONNABORTED
            if cp[].write_closed or cp[].session.write_shutdown:
                self._last_err.set(TlsError.CLOSED)
                _ = mtx_guard^
                raise IoError.BADF

            while True:
                if cp[].session.net_pending() >= cp[].session.bio_buf_size:
                    try:
                        _ = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                    except err:
                        cp[].ssl_write_in_progress = False
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err

                var step = cp[].session.write_plaintext(data)
                if step.is_bytes():
                    cp[].ssl_write_in_progress = False
                    var written = step.bytes_count()
                    try:
                        _ = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                    except err:
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err
                    self._last_err.clear()
                    _ = mtx_guard^
                    return written
                if step.is_want_write():
                    cp[].ssl_write_in_progress = True
                    try:
                        _ = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                    except err:
                        cp[].ssl_write_in_progress = False
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err
                    continue
                if step.is_want_read():
                    cp[].ssl_write_in_progress = False
                    try:
                        _ = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                    except err:
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err
                    break
                cp[].ssl_write_in_progress = False
                self._last_err = cp[].session.last_write_err
                _ = mtx_guard^
                raise step.error().to_io_error()

            _ = mtx_guard^
            try:
                self._pump_split_want_read(
                    cp, io, deadline_ns, stop_token, eof_signaled
                )
            except err:
                self._last_err.set(TlsError.from_io_error(err))
                raise err
            continue

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        var eff_timeout = timeout
        if not eff_timeout:
            if case .some(cp) = self._core:
                eff_timeout = cp[].io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var off = 0
        var total = len(data)
        while off < total:
            try:
                var n = self._write_with_deadline(
                    io,
                    data.unsafe_subspan(offset=off, length=total - off),
                    deadline_ns,
                    stop_token,
                )
                if n == 0:
                    if off > 0:
                        if case .some(cp) = self._core:
                            cp[].poisoned = True
                            cp[].session.poisoned = True
                    raise IoError.EOF
                off += n
            except err:
                if off > 0:
                    if case .some(cp) = self._core:
                        cp[].poisoned = True
                        cp[].session.poisoned = True
                raise err

    def _write_split_chain_span[
        I: Io
    ](
        mut self,
        cp: MutPointer[_TlsSplitCore[Self.R, Self.W], MutUntrackedOrigin],
        mut io: I,
        src: Span[UInt8, _],
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
        mut chain: BufChain,
        mut total_written: Int,
        mut any_flushed: Bool,
        mut mtx_guard: Optional[LocalMutexGuard],
    ) raises IoError:
        var seg_off = 0
        var seg_len = len(src)
        var eof_signaled = False
        while seg_off < seg_len:
            if not mtx_guard:
                try:
                    mtx_guard = Optional(
                        _lock_split_mutex(
                            io,
                            cp[].write_flush_mutex,
                            deadline_ns,
                            stop_token,
                        )
                    )
                except err:
                    if total_written > 0 or any_flushed:
                        cp[].poisoned = True
                        cp[].session.poisoned = True
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                if cp[].poisoned or cp[].session.poisoned:
                    self._last_err.set(TlsError.POISONED)
                    raise IoError.CONNABORTED
                if cp[].write_closed or cp[].session.write_shutdown:
                    self._last_err.set(TlsError.CLOSED)
                    raise IoError.BADF

            if stop_token.stop_requested():
                cp[].ssl_write_in_progress = False
                if total_written > 0 or any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
                raise IoError.STOPPED

            var sub = src.unsafe_subspan(
                offset=seg_off, length=seg_len - seg_off
            )
            var step = cp[].session.write_plaintext(sub)
            if step.is_bytes():
                cp[].ssl_write_in_progress = False
                var w = step.bytes_count()
                seg_off += w
                total_written += w
                chain.advance(w)
                eof_signaled = False
            elif step.is_want_write():
                cp[].ssl_write_in_progress = True
                try:
                    var fl = _flush_split_wbio_locked(
                        cp,
                        io,
                        deadline_ns,
                        stop_token,
                        poison_on_any_err=(total_written > 0 or any_flushed),
                    )
                    if fl > 0:
                        any_flushed = True
                except err:
                    cp[].ssl_write_in_progress = False
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
            elif step.is_want_read():
                cp[].ssl_write_in_progress = False
                try:
                    var fl = _flush_split_wbio_locked(
                        cp,
                        io,
                        deadline_ns,
                        stop_token,
                        poison_on_any_err=(total_written > 0 or any_flushed),
                    )
                    if fl > 0:
                        any_flushed = True
                except err:
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
                # Release write_flush_mutex before waiting/reading on read_half
                mtx_guard = None
                try:
                    self._pump_split_want_read(
                        cp, io, deadline_ns, stop_token, eof_signaled
                    )
                except err:
                    if total_written > 0 or any_flushed:
                        cp[].poisoned = True
                        cp[].session.poisoned = True
                    self._last_err.set(TlsError.from_io_error(err))
                    raise err
            else:
                cp[].ssl_write_in_progress = False
                if total_written > 0 or any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err = cp[].session.last_write_err
                raise step.error().to_io_error()

    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        guard case .some(var cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        if chain.is_empty():
            return 0
        if stop_token.stop_requested():
            self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
            raise IoError.STOPPED

        var eff_timeout = timeout if timeout else cp[].io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var mtx_guard: Optional[LocalMutexGuard]
        try:
            mtx_guard = Optional(
                _lock_split_mutex(
                    io, cp[].write_flush_mutex, deadline_ns, stop_token
                )
            )
        except err:
            self._last_err.set(TlsError.from_io_error(err))
            raise err

        if cp[].poisoned or cp[].session.poisoned:
            self._last_err.set(TlsError.POISONED)
            raise IoError.CONNABORTED
        if cp[].write_closed or cp[].session.write_shutdown:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF

        var total_written = 0
        var any_flushed = False
        var iovs = Array[iovec, 16](fill=iovec())
        var iov_ptr = Pointer(to=iovs[0]).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var stage = Array[UInt8, Self._WRITE_CHAIN_COALESCE_SIZE](
            uninitialized=True
        )
        var stage_ptr = Pointer(to=stage[0]).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

        while not chain.is_empty():
            var cnt = chain.fill_iovecs(iov_ptr, 16)
            if cnt == 0:
                break

            if cnt == 1:
                var seg_len = Int(iovs[0].iov_len)
                if seg_len <= 0:
                    break
                guard case .some(base) = iovs[0].iov_base else:
                    break
                var seg_ptr = (
                    base.unsafe_bitcast[UInt8]()
                    .as_imm()
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )
                self._write_split_chain_span(
                    cp,
                    io,
                    Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=seg_ptr, length=seg_len
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                    mtx_guard,
                )
                continue

            var stage_len = 0
            var idx = 0
            while idx < cnt:
                var seg_len = Int(iovs[idx].iov_len)
                if seg_len <= 0:
                    idx += 1
                    continue
                guard case .some(base) = iovs[idx].iov_base else:
                    idx += 1
                    continue
                var seg_ptr = (
                    base.unsafe_bitcast[UInt8]()
                    .as_imm()
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )

                if (
                    stage_len == 0
                    and seg_len >= Self._WRITE_CHAIN_COALESCE_SIZE
                ):
                    self._write_split_chain_span(
                        cp,
                        io,
                        Span[UInt8, ImmUntrackedOrigin](
                            unsafe_ptr=seg_ptr, length=seg_len
                        ),
                        deadline_ns,
                        stop_token,
                        chain,
                        total_written,
                        any_flushed,
                        mtx_guard,
                    )
                    break

                if stage_len + seg_len <= Self._WRITE_CHAIN_COALESCE_SIZE:
                    unsafe_memcpy(
                        dest=stage_ptr.unsafe_offset(stage_len),
                        src=seg_ptr,
                        count=seg_len,
                    )
                    stage_len += seg_len
                    idx += 1
                    if stage_len == Self._WRITE_CHAIN_COALESCE_SIZE:
                        self._write_split_chain_span(
                            cp,
                            io,
                            Span[UInt8, ImmUntrackedOrigin](
                                unsafe_ptr=stage_ptr.as_imm(),
                                length=stage_len,
                            ),
                            deadline_ns,
                            stop_token,
                            chain,
                            total_written,
                            any_flushed,
                            mtx_guard,
                        )
                        stage_len = 0
                        break
                else:
                    var space = Self._WRITE_CHAIN_COALESCE_SIZE - stage_len
                    unsafe_memcpy(
                        dest=stage_ptr.unsafe_offset(stage_len),
                        src=seg_ptr,
                        count=space,
                    )
                    stage_len = Self._WRITE_CHAIN_COALESCE_SIZE
                    self._write_split_chain_span(
                        cp,
                        io,
                        Span[UInt8, ImmUntrackedOrigin](
                            unsafe_ptr=stage_ptr.as_imm(),
                            length=stage_len,
                        ),
                        deadline_ns,
                        stop_token,
                        chain,
                        total_written,
                        any_flushed,
                        mtx_guard,
                    )
                    stage_len = 0
                    break

            if stage_len > 0:
                self._write_split_chain_span(
                    cp,
                    io,
                    Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=stage_ptr.as_imm(),
                        length=stage_len,
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                    mtx_guard,
                )

        if not mtx_guard:
            try:
                mtx_guard = Optional(
                    _lock_split_mutex(
                        io, cp[].write_flush_mutex, deadline_ns, stop_token
                    )
                )
            except err:
                self._last_err.set(TlsError.from_io_error(err))
                raise err

        if cp[].session.net_pending() > 0:
            try:
                _ = _flush_split_wbio_locked(
                    cp,
                    io,
                    deadline_ns,
                    stop_token,
                    poison_on_any_err=(total_written > 0 or any_flushed),
                )
            except err:
                self._last_err.set(TlsError.from_io_error(err))
                _ = mtx_guard^
                raise err
        self._last_err.clear()
        _ = mtx_guard^
        return total_written

    def flush[I: Io](mut self, mut io: I) raises IoError:
        guard case .some(cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        var deadline_ns = _compute_deadline_ns(io, cp[].io_timeout)
        var mtx_guard = _lock_split_mutex(
            io, cp[].write_flush_mutex, deadline_ns, StopToken()
        )
        if cp[].poisoned or cp[].session.poisoned:
            self._last_err.set(TlsError.POISONED)
            raise IoError.CONNABORTED
        if cp[].write_closed or not cp[].has_write_half:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        _ = _flush_split_wbio_locked(cp, io, deadline_ns, StopToken())
        cp[].write_half.unsafe_ptr()[].flush(io)
        _ = mtx_guard^

    def key_update[
        I: Io
    ](mut self, mut io: I, request_peer_update: Bool = True) raises TlsError:
        guard case .some(cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise TlsError.CLOSED
        var deadline_ns = _compute_deadline_ns(io, cp[].io_timeout)
        var mtx_guard: LocalMutexGuard
        try:
            mtx_guard = _lock_split_mutex(
                io, cp[].write_flush_mutex, deadline_ns, StopToken()
            )
        except err:
            var mapped = TlsError.from_io_error(err)
            self._last_err.set(mapped)
            raise mapped
        if cp[].poisoned or cp[].session.poisoned:
            self._last_err.set(TlsError.POISONED)
            raise TlsError.POISONED
        if cp[].write_closed:
            self._last_err.set(TlsError.CLOSED)
            raise TlsError.CLOSED
        try:
            cp[].session.key_update(request_peer_update)
        except tls_err:
            self._last_err.set(tls_err)
            raise tls_err
        try:
            _ = _flush_split_wbio_locked(
                cp, io, deadline_ns, StopToken(), poison_on_any_err=True
            )
        except err:
            var mapped = TlsError.from_io_error(err)
            self._last_err.set(mapped)
            raise mapped
        _ = mtx_guard^

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        guard case .some(cp) = self._core else:
            self._last_err.set(TlsError.CLOSED)
            raise IoError.BADF
        var deadline_ns = _compute_deadline_ns(io, cp[].io_timeout)
        var mtx_guard = _lock_split_mutex(
            io, cp[].write_flush_mutex, deadline_ns, StopToken()
        )
        if cp[].poisoned or cp[].session.poisoned:
            self._last_err.set(TlsError.POISONED)
            raise IoError.CONNABORTED
        if cp[].write_closed:
            return
        if not cp[].session.write_shutdown:
            while True:
                var step = cp[].session.shutdown_step()
                if cp[].session.net_pending() > 0:
                    _ = _flush_split_wbio_locked(
                        cp, io, deadline_ns, StopToken()
                    )
                if step.is_done() or step.is_want_read():
                    break
                if step.is_want_write():
                    continue
                self._last_err = cp[].session.last_write_err
                raise step.error().to_io_error()
        if cp[].has_write_half:
            cp[].write_half.unsafe_ptr()[].shutdown_write(io)
        _ = mtx_guard^

    @inline(.always)
    def reunite(
        deinit self, var read_half: TlsReadHalf[Self.R, Self.W]
    ) raises TlsError -> TlsStream[TcpStream] where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return read_half^.reunite(self^)

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if case .some(cp) = self._core:
            var close_err: Optional[IoError] = None
            var deadline_ns = _compute_deadline_ns(io, cp[].io_timeout)
            try:
                var mtx_guard = _lock_split_mutex(
                    io, cp[].write_flush_mutex, deadline_ns, StopToken()
                )
                if not cp[].write_closed:
                    if (
                        not cp[].poisoned
                        and not cp[].session.poisoned
                        and cp[].session.handshake_done
                        and not cp[].session.write_shutdown
                    ):
                        try:
                            while True:
                                var step = cp[].session.shutdown_step()
                                if cp[].session.net_pending() > 0:
                                    _ = _flush_split_wbio_locked(
                                        cp, io, deadline_ns, StopToken()
                                    )
                                if step.is_done() or step.is_want_read():
                                    break
                                if step.is_want_write():
                                    continue
                                raise step.error().to_io_error()
                        except err:
                            close_err = Optional(rebind_var[IoError](err))
                    cp[].write_closed = True
                    if cp[].has_write_half:
                        try:
                            cp[].write_half.unsafe_ptr()[].shutdown_write(io)
                        except:
                            pass
                        cp[].has_write_half = False
                        var wh = (
                            cp[].write_half.unsafe_ptr().unsafe_take_pointee()
                        )
                        try:
                            _close_write_half(wh^, io)
                        except err2:
                            if not close_err:
                                close_err = Optional(rebind_var[IoError](err2))
                _ = mtx_guard^
            except err:
                if not close_err:
                    close_err = Optional(rebind_var[IoError](err))
                if not cp[].write_closed:
                    cp[].write_closed = True
                    if cp[].has_write_half:
                        try:
                            cp[].write_half.unsafe_ptr()[].shutdown_write(io)
                        except:
                            pass
                        cp[].has_write_half = False
                        var wh = (
                            cp[].write_half.unsafe_ptr().unsafe_take_pointee()
                        )
                        try:
                            _close_write_half(wh^, io)
                        except:
                            pass

            if cp[].refs.fetch_sub[ordering=.acquire_release](
                UInt8(1)
            ) == UInt8(1):
                if cp[].has_read_half:
                    cp[].has_read_half = False
                    var rh = cp[].read_half.unsafe_ptr().unsafe_take_pointee()
                    try:
                        _close_read_half(rh^, io)
                    except err3:
                        if not close_err:
                            close_err = Optional(rebind_var[IoError](err3))
                cp[].session.free_now()
                _free_tls_split_core(cp)
            if case .some(e) = close_err:
                raise e

    def abort[I: Io](deinit self, mut io: I):
        if case .some(cp) = self._core:
            cp[].poisoned = True
            cp[].session.poisoned = True
            cp[].write_closed = True
            if cp[].has_write_half:
                cp[].has_write_half = False
                var wh = cp[].write_half.unsafe_ptr().unsafe_take_pointee()
                try:
                    _close_write_half(wh^, io)
                except:
                    pass
            if cp[].refs.fetch_sub[ordering=.acquire_release](
                UInt8(1)
            ) == UInt8(1):
                if cp[].has_read_half:
                    cp[].has_read_half = False
                    var rh = cp[].read_half.unsafe_ptr().unsafe_take_pointee()
                    try:
                        _close_read_half(rh^, io)
                    except:
                        pass
                cp[].session.free_now()
                _free_tls_split_core(cp)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingTlsWriteHalf[
        io_origin=io_origin, R=Self.R, W=Self.W, I=I
    ]:
        return ClosingTlsWriteHalf[
            io_origin=io_origin, R=Self.R, W=Self.W, I=I
        ](self^, io)


# ===-----------------------------------------------------------------------===#
# Split Half Handles & Linear Closing Guards
# ===-----------------------------------------------------------------------===#


struct TlsReadHalfHandle[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, origin: MutOrigin
](TrivialRegisterPassable):
    """Zero-cost 8-byte `[]`-free forwarding view over a guarded `TlsReadHalf`.
    """

    var _ptr: MutPointer[TlsReadHalf[Self.R, Self.W], Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[TlsReadHalf[Self.R, Self.W], Self.origin]
    ):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] TlsReadHalf[Self.R, Self.W]:
        return self._ptr[]

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._ptr[].last_tls_error()

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_read"
    ) -> TlsErrorContext:
        return self._ptr[].last_error_context(op)

    @inline(.always)
    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        return self._ptr[].connection_info()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self._ptr[].is_read_eof()

    @inline(.always)
    def selected_alpn(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].selected_alpn()

    @inline(.always)
    def server_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].server_name()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def set_io_timeout(self, timeout: Optional[Duration]):
        self._ptr[].set_io_timeout(timeout)

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        return self._ptr[].fd()

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return self._ptr[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return self._ptr[].local_addr(io)

    @inline(.always)
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)

    @inline(.always)
    def read_with[
        I: Io
    ](
        self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].read_with(io, buf, timeout, stop_token)


struct TlsWriteHalfHandle[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, origin: MutOrigin
](TrivialRegisterPassable):
    """Zero-cost 8-byte `[]`-free forwarding view over a guarded `TlsWriteHalf`.
    """

    var _ptr: MutPointer[TlsWriteHalf[Self.R, Self.W], Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[TlsWriteHalf[Self.R, Self.W], Self.origin]
    ):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] TlsWriteHalf[Self.R, Self.W]:
        return self._ptr[]

    @inline(.always)
    def is_poisoned(self) -> Bool:
        return self._ptr[].is_poisoned()

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        return self._ptr[].last_tls_error()

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_write"
    ) -> TlsErrorContext:
        return self._ptr[].last_error_context(op)

    @inline(.always)
    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        return self._ptr[].connection_info()

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self._ptr[].is_read_eof()

    @inline(.always)
    def selected_alpn(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].selected_alpn()

    @inline(.always)
    def server_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].server_name()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def set_io_timeout(self, timeout: Optional[Duration]):
        self._ptr[].set_io_timeout(timeout)

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        return self._ptr[].fd()

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return self._ptr[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return self._ptr[].local_addr(io)

    @inline(.always)
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

    @inline(.always)
    def write_with[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_with(io, data, timeout, stop_token)

    @inline(.always)
    def write_all[
        I: Io
    ](
        self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        self._ptr[].write_all(io, data, timeout, stop_token)

    @inline(.always)
    def write_chain[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain(io, chain, timeout, stop_token)

    @inline(.always)
    def flush[I: Io](self, mut io: I) raises IoError:
        self._ptr[].flush(io)

    @inline(.always)
    def key_update[
        I: Io
    ](self, mut io: I, request_peer_update: Bool = True) raises TlsError:
        self._ptr[].key_update(io, request_peer_update)

    @inline(.always)
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingTlsReadHalf[
    io_origin: MutOrigin,
    //,
    R: AsyncRead & Movable,
    W: AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingTlsReadHalf must be consumed via `with rd^.closing(io) as r:`,"
        " `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: TlsReadHalf[Self.R, Self.W]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var half: TlsReadHalf[Self.R, Self.W],
        ref[Self.io_origin] io: Self.I,
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> TlsReadHalfHandle[Self.R, Self.W, origin_of(self.half)] __accesses(
        none Self.io_origin
    ):
        return TlsReadHalfHandle[Self.R, Self.W, origin_of(self.half)](
            Pointer(to=self.half)
        )

    @inline(.always)
    def close(deinit self) raises IoError:
        self.half^.close(self._io[])

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.half.is_poisoned():
            self.half^.abort(self._io[])
        else:
            try:
                self.half^.close(self._io[])
            except:
                pass


struct ClosingTlsWriteHalf[
    io_origin: MutOrigin,
    //,
    R: AsyncRead & Movable,
    W: AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingTlsWriteHalf must be consumed via `with wr^.closing(io) as w:`,"
        " `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: TlsWriteHalf[Self.R, Self.W]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var half: TlsWriteHalf[Self.R, Self.W],
        ref[Self.io_origin] io: Self.I,
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> TlsWriteHalfHandle[Self.R, Self.W, origin_of(self.half)] __accesses(
        none Self.io_origin
    ):
        return TlsWriteHalfHandle[Self.R, Self.W, origin_of(self.half)](
            Pointer(to=self.half)
        )

    @inline(.always)
    def close(deinit self) raises IoError:
        self.half^.close(self._io[])

    @inline(.always)
    def abort(deinit self):
        self.half^.abort(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        if self.half.is_poisoned():
            self.half^.abort(self._io[])
        else:
            try:
                self.half^.close(self._io[])
            except:
                pass
