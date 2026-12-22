"""Layer-1 `TlsStream[S]`, linear `ClosingTlsStream`, and full-duplex `TlsReadHalf`/`TlsWriteHalf`."""

from std.atomic import Atomic
from std.collections import Array
from std.ffi import c_int, c_size_t, external_call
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
from std.sys import CompilationTarget, align_of, inlined_assembly, size_of

from perno import (
    AsyncPipe,
    Duration,
    IoError,
    SockAddr,
    StopToken,
    TcpStream,
    UnixStream,
)
from perno.bytes import BufChain
from perno.spi import (
    AsyncClose,
    AsyncRead,
    AsyncWrite,
    AsyncWriteVectored,
    Io,
    LocalMutex,
    LocalMutexGuard,
    OwnedReadHalf,
    OwnedWriteHalf,
    SlabAllocator,
    SplittableStream,
    WithStopToken,
    WithTimeout,
    iovec,
)
from perno_tls._compat import downcast, forget_deinit, rebind_var
from perno_tls.certs import OcspResponse
from perno_tls.config import TlsVersion
from perno_tls.error import TlsError, TlsErrorContext, TlsLastError
from perno_tls.session import TlsConnectionInfo, TlsSession, _tls_wall_now_secs


# ===-----------------------------------------------------------------------===#
# Shared Zero-Alloc Reborrow & Vectored/BufChain Coalescing Helpers
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _reborrow_str[
    dst_life: ImmOrigin
](opt: Optional[StringSpan[_]]) -> Optional[StringSpan[dst_life]]:
    guard case .some(s) = opt else:
        return None
    return Optional(
        StringSpan[dst_life](
            unsafe_from_utf8=Span[UInt8, dst_life](
                unsafe_ptr=s.as_bytes()
                .unsafe_ptr()
                .unsafe_origin_cast[dst_life](),
                length=s.byte_length(),
            )
        )
    )


@inline(.always)
def _reborrow_bytes[
    dst_life: ImmOrigin
](opt: Optional[Span[UInt8, _]]) -> Optional[Span[UInt8, dst_life]]:
    guard case .some(b) = opt else:
        return None
    return Optional(
        Span[UInt8, dst_life](
            unsafe_ptr=b.unsafe_ptr().as_imm().unsafe_origin_cast[dst_life](),
            length=len(b),
        )
    )


@fieldwise_init
struct _FirstIovec(TrivialRegisterPassable):
    var idx: Int
    var length: Int
    var ptr: ImmPointer[UInt8, ImmUnsafeUntrackedOrigin]
    var has_second: Bool


@inline(.always)
def _scan_first_iovec(
    iov_ptr: ImmPointer[iovec, ImmUnsafeUntrackedOrigin], cnt: Int
) -> _FirstIovec:
    var first_idx = -1
    var first_len = 0
    var first_ptr = ImmPointer[
        UInt8, ImmUnsafeUntrackedOrigin
    ].unsafe_dangling()
    var has_second = False
    for idx in range(cnt):
        var seg_len = Int(iov_ptr[unsafe_offset=idx].iov_len)
        if seg_len <= 0:
            continue
        guard case .some(base) = iov_ptr[unsafe_offset=idx].iov_base else:
            continue
        if first_idx < 0:
            first_idx = idx
            first_len = seg_len
            first_ptr = (
                base.unsafe_bitcast[UInt8]()
                .as_imm()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
        else:
            has_second = True
            break
    return _FirstIovec(first_idx, first_len, first_ptr, has_second)


@inline(.always)
def _coalesce_iovecs_into(
    iov_ptr: ImmPointer[iovec, ImmUnsafeUntrackedOrigin],
    start_idx: Int,
    cnt: Int,
    dst_ptr: MutPointer[UInt8, MutUnsafeUntrackedOrigin],
    max_bytes: Int,
) -> Int:
    var stage_len = 0
    for idx in range(start_idx, cnt):
        var seg_len = Int(iov_ptr[unsafe_offset=idx].iov_len)
        if seg_len <= 0:
            continue
        guard case .some(base) = iov_ptr[unsafe_offset=idx].iov_base else:
            continue
        var seg_ptr = (
            base.unsafe_bitcast[UInt8]()
            .as_imm()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var space = max_bytes - stage_len
        var to_copy = seg_len if seg_len <= space else space
        unsafe_memcpy(
            dest=dst_ptr.unsafe_offset(stage_len),
            src=seg_ptr,
            count=to_copy,
        )
        stage_len += to_copy
        if stage_len >= max_bytes:
            break
    return stage_len


@inline(.never)
def _write_vectored_coalesced_via_write[
    W: AsyncWrite & Movable, I: Io, coalesce_size: Int = 16_384
](
    mut writer: W,
    mut io: I,
    iovs: Span[iovec, _],
    start_idx: Int,
) raises IoError -> Int:
    """Cold helper holding the 16 KiB vectored coalescing buffer off the fast-path frame.
    """
    var stage = Array[UInt8, coalesce_size](uninitialized=True)
    var stage_ptr = Pointer(to=stage[0]).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var stage_len = _coalesce_iovecs_into(
        iovs.unsafe_ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin](),
        start_idx,
        len(iovs),
        stage_ptr,
        coalesce_size,
    )
    if stage_len == 0:
        return 0
    return writer.write(
        io,
        Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=stage_ptr.as_imm(), length=stage_len
        ),
    )


def _write_vectored_via_write[
    W: AsyncWrite & Movable, I: Io, coalesce_size: Int = 16_384
](mut writer: W, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
    """Shared vectored write path bypassing the 16 KiB frame for single or >=16 KiB leading segments.
    """
    var n_iovs = len(iovs)
    if n_iovs == 0:
        return 0
    var scan = _scan_first_iovec(
        iovs.unsafe_ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin](),
        n_iovs,
    )
    if scan.idx < 0:
        return 0
    if not scan.has_second or scan.length >= coalesce_size:
        return writer.write(
            io,
            Span[UInt8, ImmUnsafeUntrackedOrigin](
                unsafe_ptr=scan.ptr, length=scan.length
            ),
        )
    return _write_vectored_coalesced_via_write[W, I, coalesce_size](
        writer, io, iovs, scan.idx
    )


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
    comptime if conforms_to(S, AsyncClose):
        rebind_var[downcast[S, AsyncClose]](stream^).close(io)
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
    comptime if conforms_to(R, AsyncClose):
        rebind_var[downcast[R, AsyncClose]](half^).close(io)
    else:
        _drop_mov(half^)


def _close_write_half[
    W: AsyncWrite & Movable, I: Io
](var half: W, mut io: I) raises IoError:
    comptime if conforms_to(W, AsyncClose):
        rebind_var[downcast[W, AsyncClose]](half^).close(io)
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


trait AsyncReadWith:
    """Optional capability trait for non-TCP transports honoring deadlines and `StopToken` on reads.
    """

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        ...


trait AsyncWriteWith:
    """Optional capability trait for non-TCP transports honoring deadlines and `StopToken` on writes.
    """

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        ...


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
    var timeout_opt: Optional[Duration] = None
    if case .some(rem) = rem_opt:
        timeout_opt = Optional(Duration.from_ns(rem))
    comptime if S == TcpStream:
        return rebind[MutPointer[TcpStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].read_with(io, buf, timeout_opt, stop_token)
    elif S == OwnedReadHalf:
        return rebind[MutPointer[OwnedReadHalf, origin_of(stream)]](
            Pointer(to=stream)
        )[].read_with(io, buf, timeout_opt, stop_token)
    elif S == UnixStream:
        return rebind[MutPointer[UnixStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].read_with(io, buf, timeout_opt, stop_token)
    elif S == AsyncPipe:
        var pipe_ptr = rebind[MutPointer[AsyncPipe, origin_of(stream)]](
            Pointer(to=stream)
        )
        if pipe_ptr[].is_closed():
            raise IoError.BADF
        if len(buf) == 0:
            return 0
        if Bool(timeout_opt) or stop_token.stop_possible():
            io.io_poll_readable(pipe_ptr[].fd, timeout_opt, stop_token)
        return pipe_ptr[].read(io, buf)
    elif conforms_to(S, AsyncReadWith):
        return (
            Pointer(to=stream)
            .unsafe_bitcast[downcast[S, AsyncReadWith]]()[]
            .read_with(io, buf, timeout_opt, stop_token)
        )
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
    var timeout_opt: Optional[Duration] = None
    if case .some(rem) = rem_opt:
        timeout_opt = Optional(Duration.from_ns(rem))
    comptime if S == TcpStream:
        return rebind[MutPointer[TcpStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].write_with(io, data, timeout_opt, stop_token)
    elif S == OwnedWriteHalf:
        return rebind[MutPointer[OwnedWriteHalf, origin_of(stream)]](
            Pointer(to=stream)
        )[].write_with(io, data, timeout_opt, stop_token)
    elif S == UnixStream:
        return rebind[MutPointer[UnixStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].write_with(io, data, timeout_opt, stop_token)
    elif S == AsyncPipe:
        var pipe_ptr = rebind[MutPointer[AsyncPipe, origin_of(stream)]](
            Pointer(to=stream)
        )
        if pipe_ptr[].is_closed():
            raise IoError.BADF
        if len(data) == 0:
            return 0
        if Bool(timeout_opt) or stop_token.stop_possible():
            io.io_poll_writable(pipe_ptr[].fd, timeout_opt, stop_token)
        return pipe_ptr[].write(io, data)
    elif conforms_to(S, AsyncWriteWith):
        return (
            Pointer(to=stream)
            .unsafe_bitcast[downcast[S, AsyncWriteWith]]()[]
            .write_with(io, data, timeout_opt, stop_token)
        )
    else:
        return stream.write(io, data)


@inline(.always)
def _writev2_with_ctrl[
    S: AsyncWrite & Movable, I: Io
](
    mut stream: S,
    mut io: I,
    s1: Span[UInt8, _],
    s2: Span[UInt8, _],
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
) raises IoError -> Int:
    """Sends two discontiguous BIO ring wraparound slices in a single 2-iovec `writev`.
    """
    if stop_token.stop_requested():
        raise IoError.STOPPED
    var rem_opt = _remaining_ns(io, deadline_ns)
    var timeout_opt: Optional[Duration] = None
    if case .some(rem) = rem_opt:
        timeout_opt = Optional(Duration.from_ns(rem))
    var fd: Int32
    comptime if S == TcpStream:
        fd = rebind[MutPointer[TcpStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].fd
    elif S == OwnedWriteHalf:
        fd = rebind[MutPointer[OwnedWriteHalf, origin_of(stream)]](
            Pointer(to=stream)
        )[].fd
    elif S == UnixStream:
        fd = rebind[MutPointer[UnixStream, origin_of(stream)]](
            Pointer(to=stream)
        )[].fd
    else:
        return _write_with_ctrl(stream, io, s1, deadline_ns, stop_token)
    var iovs = Array[iovec, 2](fill=iovec())
    var p1 = (
        s1.unsafe_ptr()
        .unsafe_mut_cast[True]()
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    var p2 = (
        s2.unsafe_ptr()
        .unsafe_mut_cast[True]()
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    iovs[0] = iovec(Optional(p1), c_size_t(len(s1)))
    iovs[1] = iovec(Optional(p2), c_size_t(len(s2)))
    var iov_imm = (
        iovs.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](iov_imm)
    var n = io.io_writev_with(fd, iov_imm, 2, timeout_opt, stop_token)
    inlined_assembly[
        "", NoneType, constraints="r,~{memory}", has_side_effect=True
    ](iov_imm)
    deinit(iovs^)
    return n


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
    AsyncClose,
    AsyncRead,
    AsyncWrite,
    AsyncWriteVectored,
    Deinitable where conforms_to(S, Deinitable) else (
        "Use `with tls^.closing(io) as s:` or `.close(io)` / `.abort(io)` on a"
        " `TlsStream` wrapping a linear transport"
    ),
    Movable,
    SplittableStream where conforms_to(S, SplittableStream),
):
    """Layer-1 FiberIo TLS 1.2/1.3 stream wrapping any `AsyncRead & AsyncWrite` transport.

    All memory BIO rings live behind `BIO*` inside `TlsSession`, keeping `TlsStream`
    compact with zero hot-path heap allocations (`alloc_spy == 0` in steady state).
    """

    comptime ReadHalf = TlsReadHalf[
        downcast[Self.S, SplittableStream].ReadHalf,
        downcast[Self.S, SplittableStream].WriteHalf,
    ]
    comptime WriteHalf = TlsWriteHalf[
        downcast[Self.S, SplittableStream].ReadHalf,
        downcast[Self.S, SplittableStream].WriteHalf,
    ]
    comptime DEFAULT_CLOSE_NOTIFY_TIMEOUT: Duration = Duration.secs(5)
    comptime _WRITE_CHAIN_COALESCE_SIZE: Int = 16_384
    comptime _PROBE_IDLE_MAX_STEPS: Int = 64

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
        return _reborrow_str[self_life](self.session.selected_alpn())

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated SNI hostname without heap allocation."""
        return _reborrow_str[self_life](self.session.server_name())

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated TLS cipher suite name without heap allocation.
        """
        return _reborrow_str[self_life](self.session.cipher_name())

    @inline(.always)
    def peer_verified(self) -> Bool:
        """Returns `True` if a peer certificate was presented and verified cleanly (zero alloc).
        """
        return self.session.peer_verified()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        """Returns the negotiated TLS protocol version without heap allocation.
        """
        return self.session.protocol_version()

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        """Returns the negotiated TLS protocol version name without heap allocation.
        """
        return self.session.protocol_version_name()

    @inline(.always)
    def is_resumed(self) -> Bool:
        """Returns `True` if this connection resumed a TLS session (zero alloc).
        """
        return self.session.is_resumed()

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        """Returns a zero-alloc view of the peer's stapled OCSP response DER bytes, if any.
        """
        return _reborrow_bytes[self_life](
            self.session.peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        """Returns a copy of the peer's stapled OCSP response, if present."""
        return self.session.peer_ocsp_response()

    @inline(.always)
    def fd(self) -> Int32 where Self.S == TcpStream:
        return rebind[ImmPointer[TcpStream, origin_of(self.stream)]](
            Pointer(to=self.stream)
        )[].fd

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return rebind[ImmPointer[TcpStream, origin_of(self.stream)]](
            Pointer(to=self.stream)
        )[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        return rebind[ImmPointer[TcpStream, origin_of(self.stream)]](
            Pointer(to=self.stream)
        )[].local_addr(io)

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
        """Drains `net_bio` ciphertext to `self.stream`, sending ring wraparounds in a single 2-iovec `writev`.
        """
        if self._flushing:
            return 0
        self._flushing = True
        var total_sent = 0
        var precommitted = False
        try:
            while True:
                var pending = self.session.net_pending()
                if pending <= 0:
                    break
                var chunk = self.session.net_read_view()
                var chunk_len = len(chunk)
                if chunk_len == 0:
                    break
                comptime if Self.S == TcpStream:
                    if chunk_len < pending and poison_on_any_err:
                        # BIO ring wraparound: pre-commit first half (safe because no
                        # SSL_write/SSL_read runs during _flush_wbio) and flush both halves
                        # in one 2-iovec writev syscall.
                        self.session.net_read_commit(chunk_len)
                        precommitted = True
                        var chunk2 = self.session.net_read_view()
                        var chunk2_len = len(chunk2)
                        var off1 = 0
                        var off2 = 0
                        while off1 < chunk_len:
                            var sub1 = chunk.unsafe_subspan(
                                offset=off1, length=chunk_len - off1
                            )
                            var n: Int
                            if chunk2_len > 0:
                                n = _writev2_with_ctrl(
                                    self.stream,
                                    io,
                                    sub1,
                                    chunk2,
                                    deadline_ns,
                                    stop_token,
                                )
                            else:
                                n = _write_with_ctrl(
                                    self.stream,
                                    io,
                                    sub1,
                                    deadline_ns,
                                    stop_token,
                                )
                            if n <= 0:
                                self.session.poisoned = True
                                self.session.last_write_err.set(
                                    TlsError.from_io_error(IoError.EOF)
                                )
                                self.session._last_dir_is_write = True
                                self._flushing = False
                                raise IoError.EOF
                            total_sent += n
                            var rem1 = chunk_len - off1
                            if n <= rem1:
                                off1 += n
                            else:
                                var n2 = n - rem1
                                off1 = chunk_len
                                self.session.net_read_commit(n2)
                                off2 = n2
                        precommitted = False
                        while off2 < chunk2_len:
                            var sub2 = chunk2.unsafe_subspan(
                                offset=off2, length=chunk2_len - off2
                            )
                            var n = _write_with_ctrl(
                                self.stream,
                                io,
                                sub2,
                                deadline_ns,
                                stop_token,
                            )
                            if n <= 0:
                                self.session.poisoned = True
                                self.session.last_write_err.set(
                                    TlsError.from_io_error(IoError.EOF)
                                )
                                self.session._last_dir_is_write = True
                                self._flushing = False
                                raise IoError.EOF
                            self.session.net_read_commit(n)
                            off2 += n
                            total_sent += n
                        continue
                var off = 0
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
            if total_sent > 0 or poison_on_any_err or precommitted:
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

            if self.session.has_session_cache():
                self.session.refresh_cache_clock(io.io_now_ns())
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

            if self.session.has_session_cache():
                self.session.refresh_cache_clock(io.io_now_ns())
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
        var any_flushed = False
        while True:
            if stop_token.stop_requested():
                if any_flushed:
                    self.session.poisoned = True
                self.session.last_write_err.set(
                    TlsError.from_io_error(IoError.STOPPED)
                )
                self.session._last_dir_is_write = True
                raise IoError.STOPPED

            if self.session.net_pending() >= self.session.bio_buf_size:
                var fl = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                if fl > 0:
                    any_flushed = True

            var step = self.session.write_plaintext(data)
            if step.is_bytes():
                var written = step.bytes_count()
                _ = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                return written
            if step.is_want_write():
                var fl = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                if fl > 0:
                    any_flushed = True
                continue
            if step.is_want_read():
                var fl = self._flush_wbio(
                    io, deadline_ns, stop_token, poison_on_any_err=True
                )
                if fl > 0:
                    any_flushed = True
                var wview = self.session.net_write_view()
                if len(wview) == 0:
                    if any_flushed:
                        self.session.poisoned = True
                    self.session.last_write_err.set(TlsError.OPENSSL_ERROR)
                    self.session._last_dir_is_write = True
                    raise IoError.NO_BUFS
                var n: Int
                try:
                    n = _read_with_ctrl(
                        self.stream, io, wview, deadline_ns, stop_token
                    )
                except err:
                    if any_flushed:
                        self.session.poisoned = True
                    self.session.last_write_err.set(TlsError.from_io_error(err))
                    self.session._last_dir_is_write = True
                    raise err
                if n > 0:
                    self.session.net_write_commit(n)
                    eof_signaled = False
                else:
                    if eof_signaled:
                        if any_flushed:
                            self.session.poisoned = True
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
            if any_flushed:
                self.session.poisoned = True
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

    @inline(.always)
    def write_chain[
        I: Io
    ](mut self, mut io: I, mut chain: BufChain) raises IoError -> Int:
        return self.write_chain_with(io, chain, None, StopToken())

    @inline(.always)
    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self.write_chain_with(io, chain, timeout, stop_token)

    @inline(.never)
    def _write_chain_coalesce_step[
        I: Io
    ](
        mut self,
        mut io: I,
        iov_ptr: ImmPointer[iovec, ImmUnsafeUntrackedOrigin],
        start_idx: Int,
        cnt: Int,
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
        mut chain: BufChain,
        mut total_written: Int,
        mut any_flushed: Bool,
    ) raises IoError:
        """Cold helper holding the 16 KiB coalescing buffer off the fast-path frame.
        """
        var stage = Array[UInt8, Self._WRITE_CHAIN_COALESCE_SIZE](
            uninitialized=True
        )
        var stage_ptr = Pointer(to=stage[0]).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var stage_len = _coalesce_iovecs_into(
            iov_ptr, start_idx, cnt, stage_ptr, Self._WRITE_CHAIN_COALESCE_SIZE
        )
        if stage_len > 0:
            self._write_chain_span(
                io,
                Span[UInt8, ImmUnsafeUntrackedOrigin](
                    unsafe_ptr=stage_ptr.as_imm(),
                    length=stage_len,
                ),
                deadline_ns,
                stop_token,
                chain,
                total_written,
                any_flushed,
            )

    def write_chain_with[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        """Coalesces small adjacent `BufChain` segments into a 16 KiB stack buffer
        (hoisted into an `@inline(.never)` helper so single/large fast paths do not
        inflate fiber stack frames) before `SSL_write` and flushes `wbio` once.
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
            MutUnsafeUntrackedOrigin
        ]()

        while not chain.is_empty():
            var cnt = chain.fill_iovecs(iov_ptr, 16)
            if cnt == 0:
                break

            var iov_imm = iov_ptr.as_imm()
            var scan = _scan_first_iovec(iov_imm, cnt)
            if scan.idx < 0:
                break

            # Zero-copy fast path for single or >=16 KiB leading segments (no 16 KiB frame)
            if (
                not scan.has_second
                or scan.length >= Self._WRITE_CHAIN_COALESCE_SIZE
            ):
                self._write_chain_span(
                    io,
                    Span[UInt8, ImmUnsafeUntrackedOrigin](
                        unsafe_ptr=scan.ptr, length=scan.length
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                )
                continue

            self._write_chain_coalesce_step(
                io,
                iov_imm,
                scan.idx,
                cnt,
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

    @inline(.always)
    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        """Coalesces up to 16 KiB from `iovs` into a single `SSL_write` record (zero heap allocs).

        Single-segment and >=16 KiB leading-segment calls bypass the 16 KiB
        coalescing stack frame entirely.
        """
        return _write_vectored_via_write[
            Self, I, Self._WRITE_CHAIN_COALESCE_SIZE
        ](self, io, iovs)

    def probe_idle_healthy[
        I: Io
    ](mut self, mut io: I) -> Bool where Self.S == TcpStream:
        """Non-blocking idle keep-alive health probe built on `io.io_try_recv`.

        Works identically on live OS proactors and `SimProactor` DST with zero
        heap allocations and zero `poll()`/sleep hacks:
        - Returns `True` if the connection is still open and idle.
        - Silently absorbs TLS 1.3 post-handshake `NewSessionTicket` and
          `KeyUpdate` records (refreshing `SessionCache` TTL clock) across
          fragmented chunks (up to 64 pump steps).
        - Returns `False` on peer EOF, TCP RST, TLS `close_notify`/alert,
          poisoned/closed stream, or unsolicited application bytes.
        - Invariant: if unsolicited application data was present and this
          returns `False`, 1 decrypted byte has been consumed; callers must
          discard/close the connection whenever `probe_idle_healthy` returns
          `False`.
        """
        if (
            self._closed
            or self.session.poisoned
            or not self.session.handshake_done
            or self.session.read_eof
            or self.session.write_shutdown
        ):
            return False
        var fd = self.fd()
        if fd < 0:
            return False
        if self.session.has_session_cache():
            self.session.refresh_cache_clock(io.io_now_ns())

        var flush_deadline = _compute_deadline_ns(
            io,
            self.io_timeout if self.io_timeout else Optional(Duration.secs(1)),
        )
        var probe_byte = Array[UInt8, 1](fill=UInt8(0))
        var eof_signaled = False
        for _ in range(Self._PROBE_IDLE_MAX_STEPS):
            var step = self.session.read_plaintext(Span(probe_byte))
            var pending = self.session.net_pending()
            if step.is_error():
                if pending > 0:
                    try:
                        _ = self._flush_wbio(io, flush_deadline, StopToken())
                    except:
                        pass
                return False
            if pending > 0 or step.is_want_write():
                try:
                    _ = self._flush_wbio(io, flush_deadline, StopToken())
                except:
                    return False
            if step.is_bytes():
                return False
            if step.is_eof():
                return False
            if step.is_want_write():
                continue
            if step.is_want_read():
                var wview = self.session.net_write_view()
                if len(wview) == 0:
                    return False
                var n: Int
                try:
                    n = io.io_try_recv(
                        fd,
                        wview.unsafe_ptr().unsafe_origin_cast[
                            MutUnsafeUntrackedOrigin
                        ](),
                        len(wview),
                    )
                except err:
                    return err == IoError.AGAIN
                if n > 0:
                    self.session.net_write_commit(n)
                    eof_signaled = False
                    continue
                if eof_signaled:
                    return False
                _ = self.session.signal_transport_eof()
                eof_signaled = True
                continue
            return False
        return False

    def abort_sync(mut self) where Self.S == TcpStream:
        """Emergency non-`Io` synchronous POSIX-FD teardown for destructor fallbacks.

        Bypasses proactor `io_close(fd)` tracking (`ReadinessAdapter`), so call
        ONLY in emergency destructors when no `Io` handle exists (e.g., after
        runtime/pool teardown) and the proactor shard will not reuse the FD.
        Prefer `.close(io)` or `.abort(io)` whenever an `Io` handle is available.
        """
        if self._closed:
            return
        self._closed = True
        self.session.poisoned = True
        self.session.free_now()
        comptime if CompilationTarget.is_macos() or CompilationTarget.is_linux():
            var tcp = rebind[MutPointer[TcpStream, origin_of(self.stream)]](
                Pointer(to=self.stream)
            )
            if not tcp[]._closed and tcp[].fd >= 0:
                _ = external_call["close", c_int](c_int(tcp[].fd))
                tcp[]._closed = True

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

    @inline(.always)
    def close[I: Io](deinit self, mut io: I) raises IoError:
        self^.close(io, None)

    def close[
        I: Io
    ](
        deinit self,
        mut io: I,
        close_timeout: Optional[Duration],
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

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        TlsReadHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
        TlsWriteHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
    ] where conforms_to(Self.S, SplittableStream):
        """Splits a post-handshake `TlsStream[S]` into concurrent read/write halves via shard slab (`alloc_spy == 0`).

        Closes/aborts the underlying stream cleanly before raising on any
        precondition failure (zero leaked FDs).
        """
        comptime R = downcast[Self.S, SplittableStream].ReadHalf
        comptime W = downcast[Self.S, SplittableStream].WriteHalf
        if self._closed:
            self^.abort(io)
            raise IoError.BADF
        if self.session.poisoned:
            self^.abort(io)
            raise IoError.CONNABORTED
        if not self.session.handshake_done:
            self^.abort(io)
            raise IoError.INVAL
        var spl = rebind_var[downcast[Self.S, SplittableStream]](self.stream^)
        var r_half: R
        var w_half: W
        try:
            r_half, w_half = spl^.into_split(io)
        except err:
            self.session.free_now()
            raise err
        return _make_tls_split_halves(
            io, self.session^, r_half^, w_half^, self.io_timeout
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
    def cipher_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].cipher_name()

    @inline(.always)
    def peer_verified(self) -> Bool:
        return self._ptr[].peer_verified()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        return self._ptr[].protocol_version_name()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def peer_ocsp_response_bytes(
        self,
    ) -> Optional[Span[UInt8, ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].peer_ocsp_response_bytes()

    @inline(.always)
    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        return self._ptr[].peer_ocsp_response()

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
    def probe_idle_healthy[
        I: Io
    ](self, mut io: I) -> Bool where Self.S == TcpStream:
        return self._ptr[].probe_idle_healthy(io)

    @inline(.always)
    def write_vectored[
        I: Io
    ](self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self._ptr[].write_vectored(io, iovs)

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
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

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
    var slab: Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]]

    def __init__(
        out self,
        var session: TlsSession,
        var read_half: Self.R,
        var write_half: Self.W,
        io_timeout: Optional[Duration],
        slab: Optional[
            MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]
        ] = None,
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
        self.slab = slab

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
](core: Optional[MutPointer[_TlsSplitCore[R, W], MutUnsafeUntrackedOrigin]]):
    if case .some(cp) = core:
        if cp[].refs.fetch_sub[ordering=.acquire_release](UInt8(1)) == UInt8(1):
            cp[].session.free_now()
            _free_tls_split_core(cp)


@inline(.always)
def _free_tls_split_core_storage[
    R: AsyncRead & Movable, W: AsyncWrite & Movable
](
    ptr: MutPointer[_TlsSplitCore[R, W], MutUnsafeUntrackedOrigin],
    slab_opt: Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]],
):
    comptime if size_of[_TlsSplitCore[R, W]]() <= 4096 and align_of[
        _TlsSplitCore[R, W]
    ]() <= 64:
        if case .some(slab) = slab_opt:
            slab[].free_typed[_TlsSplitCore[R, W]](ptr)
            return
    dealloc(
        ThinAllocation[_TlsSplitCore[R, W]](
            unsafe_owned_ptr=ptr
        ).unsafe_with_layout(Layout[_TlsSplitCore[R, W]].single())
    )


@inline(.always)
def _free_tls_split_core[
    R: AsyncRead & Movable, W: AsyncWrite & Movable
](ptr: MutPointer[_TlsSplitCore[R, W], MutUnsafeUntrackedOrigin]):
    var slab_opt = ptr[].slab
    ptr.unsafe_deinit_pointee()
    _free_tls_split_core_storage(ptr, slab_opt)


def _alloc_tls_split_core[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, I: Io
](mut io: I) -> Tuple[
    MutPointer[_TlsSplitCore[R, W], MutUnsafeUntrackedOrigin],
    Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]],
]:
    comptime if size_of[_TlsSplitCore[R, W]]() <= 4096 and align_of[
        _TlsSplitCore[R, W]
    ]() <= 64:
        var slab_opt = io.io_shard_slab_ptr()
        if case .some(slab) = slab_opt:
            if case .some(blk) = slab[].alloc[_TlsSplitCore[R, W]]():
                return (blk, slab_opt)
    var layout = Layout[_TlsSplitCore[R, W]].single()
    var mem = alloc(layout)
    return (
        mem^.into_thin().unsafe_leak(),
        Optional[MutPointer[SlabAllocator[], MutUnsafeUntrackedOrigin]](None),
    )


def _make_tls_split_halves[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, I: Io
](
    mut io: I,
    var session: TlsSession,
    var read_half: R,
    var write_half: W,
    io_timeout: Optional[Duration],
) -> Tuple[TlsReadHalf[R, W], TlsWriteHalf[R, W]]:
    var alloc_res = _alloc_tls_split_core[R, W](io)
    var cp = alloc_res[0]
    var used_slab = alloc_res[1]

    var r_holder = MaybeUninit[R](read_half^)
    var w_holder = MaybeUninit[W](write_half^)
    var rp = r_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    var wp = w_holder.unsafe_ptr().unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()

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
    Pointer(to=cp[].slab).unsafe_write(used_slab)

    return (TlsReadHalf[R, W](Optional(cp)), TlsWriteHalf[R, W](Optional(cp)))


def _flush_split_wbio_locked[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, I: Io
](
    cp: MutPointer[_TlsSplitCore[R, W], MutUnsafeUntrackedOrigin],
    mut io: I,
    deadline_ns: Optional[UInt64],
    stop_token: StopToken,
    poison_on_any_err: Bool = False,
    discard_if_write_closed: Bool = False,
) raises IoError -> Int:
    """Flushes `wbio -> write_half` while `cp[].write_flush_mutex` is held (2-iovec `writev` on ring wraparound).
    """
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
    var precommitted = False
    var prev_ssl_write_in_prog = cp[].ssl_write_in_progress
    try:
        while True:
            var pending = cp[].session.net_pending()
            if pending <= 0:
                break
            var chunk = cp[].session.net_read_view()
            var chunk_len = len(chunk)
            if chunk_len == 0:
                break
            comptime if W == OwnedWriteHalf:
                if chunk_len < pending and poison_on_any_err:
                    # Block concurrent TlsReadHalf SSL_read while precommitted ring
                    # bytes are in flight via 2-iovec writev so wbio cannot overwrite them.
                    cp[].ssl_write_in_progress = True
                    cp[].session.net_read_commit(chunk_len)
                    precommitted = True
                    var chunk2 = cp[].session.net_read_view()
                    var chunk2_len = len(chunk2)
                    var off1 = 0
                    var off2 = 0
                    while off1 < chunk_len:
                        var sub1 = chunk.unsafe_subspan(
                            offset=off1, length=chunk_len - off1
                        )
                        var n: Int
                        if chunk2_len > 0:
                            n = _writev2_with_ctrl(
                                cp[].write_half.unsafe_ptr()[],
                                io,
                                sub1,
                                chunk2,
                                deadline_ns,
                                stop_token,
                            )
                        else:
                            n = _write_with_ctrl(
                                cp[].write_half.unsafe_ptr()[],
                                io,
                                sub1,
                                deadline_ns,
                                stop_token,
                            )
                        if n <= 0:
                            cp[].poisoned = True
                            cp[].session.poisoned = True
                            cp[].ssl_write_in_progress = prev_ssl_write_in_prog
                            cp[]._flushing = False
                            raise IoError.EOF
                        total_sent += n
                        var rem1 = chunk_len - off1
                        if n <= rem1:
                            off1 += n
                        else:
                            var n2 = n - rem1
                            off1 = chunk_len
                            cp[].session.net_read_commit(n2)
                            off2 = n2
                    precommitted = False
                    cp[].ssl_write_in_progress = prev_ssl_write_in_prog
                    while off2 < chunk2_len:
                        var sub2 = chunk2.unsafe_subspan(
                            offset=off2, length=chunk2_len - off2
                        )
                        var n = _write_with_ctrl(
                            cp[].write_half.unsafe_ptr()[],
                            io,
                            sub2,
                            deadline_ns,
                            stop_token,
                        )
                        if n <= 0:
                            cp[].poisoned = True
                            cp[].session.poisoned = True
                            cp[]._flushing = False
                            raise IoError.EOF
                        cp[].session.net_read_commit(n)
                        off2 += n
                        total_sent += n
                    continue
            var off = 0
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
        cp[].ssl_write_in_progress = prev_ssl_write_in_prog
        cp[]._flushing = False
        return total_sent
    except err:
        if total_sent > 0 or poison_on_any_err or precommitted:
            cp[].poisoned = True
            cp[].session.poisoned = True
        cp[].ssl_write_in_progress = prev_ssl_write_in_prog
        cp[]._flushing = False
        raise err


struct TlsReadHalf[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    AsyncClose,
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
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
    ]
    var _last_err: TlsLastError

    @inline(.always)
    def __init__(
        out self,
        core: Optional[
            MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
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
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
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
        return _reborrow_str[self_life](cp.as_imm()[].session.selected_alpn())

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_str[self_life](cp.as_imm()[].session.server_name())

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_str[self_life](cp.as_imm()[].session.cipher_name())

    @inline(.always)
    def peer_verified(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.peer_verified()
        return False

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version()
        return None

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version_name()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_resumed()
        return False

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_bytes[self_life](
            cp.as_imm()[].session.peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        if case .some(cp) = self._core:
            return cp[].session.peer_ocsp_response()
        return None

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
                return rebind[
                    MutPointer[OwnedReadHalf, origin_of(cp[].read_half)]
                ](cp[].read_half.unsafe_ptr())[].fd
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
        return rebind[MutPointer[OwnedReadHalf, origin_of(cp[].read_half)]](
            cp[].read_half.unsafe_ptr()
        )[].peer_addr(io)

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
        return rebind[MutPointer[OwnedReadHalf, origin_of(cp[].read_half)]](
            cp[].read_half.unsafe_ptr()
        )[].local_addr(io)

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

            if cp[].session.has_session_cache():
                cp[].session.refresh_cache_clock(io.io_now_ns())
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
        var slab_opt = cp[].slab
        Pointer(to=cp[].write_flush_mutex).unsafe_deinit_pointee()
        Pointer(to=cp[].read_half_mutex).unsafe_deinit_pointee()
        Pointer(to=cp[].refs).unsafe_deinit_pointee()
        _free_tls_split_core_storage(cp, slab_opt)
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
    AsyncClose,
    AsyncWrite,
    AsyncWriteVectored,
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
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
    ]
    var _last_err: TlsLastError

    @inline(.always)
    def __init__(
        out self,
        core: Optional[
            MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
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
        MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin]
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
        return _reborrow_str[self_life](cp.as_imm()[].session.selected_alpn())

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_str[self_life](cp.as_imm()[].session.server_name())

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_str[self_life](cp.as_imm()[].session.cipher_name())

    @inline(.always)
    def peer_verified(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.peer_verified()
        return False

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version()
        return None

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        if case .some(cp) = self._core:
            return cp[].session.protocol_version_name()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if case .some(cp) = self._core:
            return cp[].session.is_resumed()
        return False

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        guard case .some(cp) = self._core else:
            return None
        return _reborrow_bytes[self_life](
            cp.as_imm()[].session.peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        if case .some(cp) = self._core:
            return cp[].session.peer_ocsp_response()
        return None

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
                return rebind[
                    MutPointer[OwnedWriteHalf, origin_of(cp[].write_half)]
                ](cp[].write_half.unsafe_ptr())[].fd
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
        return rebind[MutPointer[OwnedWriteHalf, origin_of(cp[].write_half)]](
            cp[].write_half.unsafe_ptr()
        )[].peer_addr(io)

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
        return rebind[MutPointer[OwnedWriteHalf, origin_of(cp[].write_half)]](
            cp[].write_half.unsafe_ptr()
        )[].local_addr(io)

    def _pump_split_want_read[
        I: Io
    ](
        mut self,
        cp: MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin],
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
        var any_flushed = False
        while True:
            var mtx_guard: LocalMutexGuard
            try:
                mtx_guard = _lock_split_mutex(
                    io, cp[].write_flush_mutex, deadline_ns, stop_token
                )
            except err:
                if any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err.set(TlsError.from_io_error(err))
                raise err

            if stop_token.stop_requested():
                if any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err.set(TlsError.from_io_error(IoError.STOPPED))
                _ = mtx_guard^
                raise IoError.STOPPED

            if cp[].poisoned or cp[].session.poisoned:
                self._last_err.set(TlsError.POISONED)
                _ = mtx_guard^
                raise IoError.CONNABORTED
            if cp[].write_closed or cp[].session.write_shutdown:
                if any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err.set(TlsError.CLOSED)
                _ = mtx_guard^
                raise IoError.BADF

            while True:
                if cp[].session.net_pending() >= cp[].session.bio_buf_size:
                    try:
                        var fl = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                        if fl > 0:
                            any_flushed = True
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
                        var fl = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                        if fl > 0:
                            any_flushed = True
                    except err:
                        cp[].ssl_write_in_progress = False
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err
                    continue
                if step.is_want_read():
                    cp[].ssl_write_in_progress = False
                    try:
                        var fl = _flush_split_wbio_locked(
                            cp,
                            io,
                            deadline_ns,
                            stop_token,
                            poison_on_any_err=True,
                        )
                        if fl > 0:
                            any_flushed = True
                    except err:
                        self._last_err.set(TlsError.from_io_error(err))
                        _ = mtx_guard^
                        raise err
                    break
                cp[].ssl_write_in_progress = False
                if any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
                self._last_err = cp[].session.last_write_err
                _ = mtx_guard^
                raise step.error().to_io_error()

            _ = mtx_guard^
            try:
                self._pump_split_want_read(
                    cp, io, deadline_ns, stop_token, eof_signaled
                )
            except err:
                if any_flushed:
                    cp[].poisoned = True
                    cp[].session.poisoned = True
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
        cp: MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin],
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

    @inline(.always)
    def write_chain[
        I: Io
    ](mut self, mut io: I, mut chain: BufChain) raises IoError -> Int:
        return self.write_chain_with(io, chain, None, StopToken())

    @inline(.always)
    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration],
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self.write_chain_with(io, chain, timeout, stop_token)

    @inline(.never)
    def _write_split_chain_coalesce_step[
        I: Io
    ](
        mut self,
        cp: MutPointer[_TlsSplitCore[Self.R, Self.W], MutUnsafeUntrackedOrigin],
        mut io: I,
        iov_ptr: ImmPointer[iovec, ImmUnsafeUntrackedOrigin],
        start_idx: Int,
        cnt: Int,
        deadline_ns: Optional[UInt64],
        stop_token: StopToken,
        mut chain: BufChain,
        mut total_written: Int,
        mut any_flushed: Bool,
        mut mtx_guard: Optional[LocalMutexGuard],
    ) raises IoError:
        """Cold helper holding the 16 KiB coalescing buffer off the fast-path frame.
        """
        var stage = Array[UInt8, Self._WRITE_CHAIN_COALESCE_SIZE](
            uninitialized=True
        )
        var stage_ptr = Pointer(to=stage[0]).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var stage_len = _coalesce_iovecs_into(
            iov_ptr, start_idx, cnt, stage_ptr, Self._WRITE_CHAIN_COALESCE_SIZE
        )
        if stage_len > 0:
            self._write_split_chain_span(
                cp,
                io,
                Span[UInt8, ImmUnsafeUntrackedOrigin](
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

    def write_chain_with[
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
            MutUnsafeUntrackedOrigin
        ]()

        while not chain.is_empty():
            var cnt = chain.fill_iovecs(iov_ptr, 16)
            if cnt == 0:
                break

            var iov_imm = iov_ptr.as_imm()
            var scan = _scan_first_iovec(iov_imm, cnt)
            if scan.idx < 0:
                break

            if (
                not scan.has_second
                or scan.length >= Self._WRITE_CHAIN_COALESCE_SIZE
            ):
                self._write_split_chain_span(
                    cp,
                    io,
                    Span[UInt8, ImmUnsafeUntrackedOrigin](
                        unsafe_ptr=scan.ptr, length=scan.length
                    ),
                    deadline_ns,
                    stop_token,
                    chain,
                    total_written,
                    any_flushed,
                    mtx_guard,
                )
                continue

            self._write_split_chain_coalesce_step(
                cp,
                io,
                iov_imm,
                scan.idx,
                cnt,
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

    @inline(.always)
    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        """Coalesces up to 16 KiB from `iovs` into a single `SSL_write` record (zero heap allocs).

        Single-segment and >=16 KiB leading-segment calls bypass the 16 KiB
        coalescing stack frame entirely.
        """
        return _write_vectored_via_write[
            Self, I, Self._WRITE_CHAIN_COALESCE_SIZE
        ](self, io, iovs)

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
    def cipher_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].cipher_name()

    @inline(.always)
    def peer_verified(self) -> Bool:
        return self._ptr[].peer_verified()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        return self._ptr[].protocol_version_name()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def peer_ocsp_response_bytes(
        self,
    ) -> Optional[Span[UInt8, ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].peer_ocsp_response_bytes()

    @inline(.always)
    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        return self._ptr[].peer_ocsp_response()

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
    def cipher_name(self) -> Optional[StringSpan[ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].cipher_name()

    @inline(.always)
    def peer_verified(self) -> Bool:
        return self._ptr[].peer_verified()

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        return self._ptr[].protocol_version()

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        return self._ptr[].protocol_version_name()

    @inline(.always)
    def is_resumed(self) -> Bool:
        return self._ptr[].is_resumed()

    @inline(.always)
    def peer_ocsp_response_bytes(
        self,
    ) -> Optional[Span[UInt8, ImmOrigin(Self.origin)]]:
        return self._ptr.as_imm()[].peer_ocsp_response_bytes()

    @inline(.always)
    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        return self._ptr[].peer_ocsp_response()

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
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_chain_with[
        I: Io
    ](
        self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        return self._ptr[].write_chain_with(io, chain, timeout, stop_token)

    @inline(.always)
    def write_vectored[
        I: Io
    ](self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        return self._ptr[].write_vectored(io, iovs)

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
