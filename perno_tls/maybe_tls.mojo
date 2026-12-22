"""Zero-vtable `MaybeTlsStream[S]` (`Plain | Tls`), linear `ClosingMaybeTlsStream`, and split halves."""

from std.collections import Array
from std.ffi import c_int, external_call
from std.memory import MaybeUninit, MutPointer, Pointer
from std.sys import CompilationTarget

from perno import (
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
    OwnedReadHalf,
    OwnedWriteHalf,
    SplittableStream,
    iovec,
)
from perno_tls._compat import downcast, forget_deinit, rebind_var
from perno_tls.certs import OcspResponse
from perno_tls.config import TlsVersion
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.session import TlsConnectionInfo
from perno_tls.stream import (
    TlsReadHalf,
    TlsStream,
    TlsWriteHalf,
    _abort_underlying_stream,
    _close_read_half,
    _close_underlying_stream,
    _close_write_half,
    _compute_deadline_ns,
    _drop_mov,
    _read_with_ctrl,
    _reborrow_bytes,
    _reborrow_str,
    _write_with_ctrl,
)


def _write_chain_plain_fallback[
    W: AsyncWrite & Movable, I: Io
](
    mut stream: W,
    mut io: I,
    mut chain: BufChain,
    eff_timeout: Optional[Duration],
    stop_token: StopToken,
) raises IoError -> Int:
    """Shared plaintext `BufChain` fallback loop for `MaybeTlsStream` & `MaybeTlsWriteHalf`.
    """
    var deadline_ns = _compute_deadline_ns(io, eff_timeout)
    var total = 0
    var iovs = Array[iovec, 16](fill=iovec())
    var iov_ptr = Pointer(to=iovs[0]).unsafe_origin_cast[
        MutUnsafeUntrackedOrigin
    ]()
    while not chain.is_empty():
        var cnt = chain.fill_iovecs(iov_ptr, 16)
        if cnt == 0:
            break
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
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            var seg_off = 0
            while seg_off < seg_len:
                if stop_token.stop_requested():
                    raise IoError.STOPPED
                var sub = Span[UInt8, ImmUnsafeUntrackedOrigin](
                    unsafe_ptr=seg_ptr.unsafe_offset(seg_off),
                    length=seg_len - seg_off,
                )
                var n = _write_with_ctrl(
                    stream, io, sub, deadline_ns, stop_token
                )
                if n == 0:
                    raise IoError.EOF
                seg_off += n
                total += n
                chain.advance(n)
            idx += 1
    return total


def _write_vectored_plain_fallback[
    W: AsyncWrite & Movable, I: Io
](mut stream: W, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
    """Shared plaintext single-segment vectored fallback for `MaybeTlsStream` & `MaybeTlsWriteHalf`.
    """
    for i in range(len(iovs)):
        var seg_len = Int(iovs[i].iov_len)
        if seg_len <= 0:
            continue
        guard case .some(base) = iovs[i].iov_base else:
            continue
        var seg_ptr = (
            base.unsafe_bitcast[UInt8]()
            .as_imm()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        return stream.write(
            io,
            Span[UInt8, ImmUnsafeUntrackedOrigin](
                unsafe_ptr=seg_ptr, length=seg_len
            ),
        )
    return 0


struct MaybeTlsStream[S: AsyncRead & AsyncWrite & Movable](
    AsyncClose,
    AsyncRead,
    AsyncWrite,
    AsyncWriteVectored,
    Deinitable where conforms_to(S, Deinitable) else (
        "Use `with stream^.closing(io) as s:` or `.close(io)` / `.abort(io)` on"
        " a `MaybeTlsStream` wrapping a linear transport"
    ),
    Movable,
    SplittableStream where conforms_to(S, SplittableStream),
):
    """Zero-vtable tagged union over a plain `S` or TLS-encrypted `TlsStream[S]`.
    """

    comptime ReadHalf = MaybeTlsReadHalf[
        downcast[Self.S, SplittableStream].ReadHalf,
        downcast[Self.S, SplittableStream].WriteHalf,
    ]
    comptime WriteHalf = MaybeTlsWriteHalf[
        downcast[Self.S, SplittableStream].ReadHalf,
        downcast[Self.S, SplittableStream].WriteHalf,
    ]

    var _is_tls: Bool
    var _closed: Bool
    var _plain_eof: Bool
    var _io_timeout: Optional[Duration]
    var _plain: MaybeUninit[Self.S]
    var _tls: MaybeUninit[TlsStream[Self.S]]

    def __init__(out self, *, var plain: Self.S):
        self._is_tls = False
        self._closed = False
        self._plain_eof = False
        self._io_timeout = None
        self._plain = MaybeUninit[Self.S](plain^)
        self._tls = MaybeUninit[TlsStream[Self.S]]()

    def __init__(out self, *, var tls: TlsStream[Self.S]):
        self._is_tls = True
        self._closed = False
        self._plain_eof = False
        self._io_timeout = tls.io_timeout
        self._plain = MaybeUninit[Self.S]()
        self._tls = MaybeUninit[TlsStream[Self.S]](tls^)

    @staticmethod
    @inline(.always)
    def plain(var stream: Self.S) -> Self:
        return Self(plain=stream^)

    @staticmethod
    @inline(.always)
    def tls(var stream: TlsStream[Self.S]) -> Self:
        return Self(tls=stream^)

    def __init__(out self, *, deinit move: Self):
        self._is_tls = move._is_tls
        self._closed = move._closed
        self._plain_eof = move._plain_eof
        self._io_timeout = move._io_timeout
        self._plain = MaybeUninit[Self.S]()
        self._tls = MaybeUninit[TlsStream[Self.S]]()
        if move._is_tls:
            self._tls.unsafe_write(move._tls.unsafe_ptr().unsafe_take_pointee())
        else:
            self._plain.unsafe_write(
                move._plain.unsafe_ptr().unsafe_take_pointee()
            )
        forget_deinit(move._plain^)
        forget_deinit(move._tls^)

    def __deinit__(deinit self) where conforms_to(Self.S, Deinitable):
        if self._is_tls:
            self._tls.unsafe_ptr().unsafe_deinit_pointee()
        else:
            self._plain.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._is_tls

    @inline(.always)
    def is_poisoned(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_poisoned()
        return False

    @inline(.always)
    def is_closed(self) -> Bool:
        return self._closed

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_tls_error()
        return TlsError.OK

    @inline(.never)
    def last_error_context(self, op: StaticString = "tls") -> TlsErrorContext:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_error_context(op)
        return TlsError.OK.with_context(op)

    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
        if self._is_tls:
            return Optional(self._tls.unsafe_ptr()[].connection_info())
        return None

    @inline(.always)
    def is_read_eof(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_read_eof()
        return self._plain_eof

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated ALPN protocol without heap allocation."""
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].selected_alpn()
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated SNI hostname without heap allocation."""
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].server_name()
        )

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated TLS cipher suite name without heap allocation.
        """
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].cipher_name()
        )

    @inline(.always)
    def peer_verified(self) -> Bool:
        """Returns `True` if TLS and peer certificate was presented and verified cleanly (zero alloc).
        """
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_verified()
        return False

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version()
        return None

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version_name()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_resumed()
        return False

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_bytes[self_life](
            self._tls.unsafe_ptr().as_imm()[].peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_ocsp_response()
        return None

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self._io_timeout = timeout
        if self._is_tls:
            self._tls.unsafe_ptr()[].set_io_timeout(timeout)

    @inline(.always)
    def fd(self) -> Int32 where Self.S == TcpStream:
        if self._is_tls:
            return rebind[
                ImmPointer[TlsStream[TcpStream], origin_of(self._tls)]
            ](self._tls.unsafe_ptr().as_imm())[].fd()
        return rebind[ImmPointer[TcpStream, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].fd

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        if self._is_tls:
            return rebind[
                ImmPointer[TlsStream[TcpStream], origin_of(self._tls)]
            ](self._tls.unsafe_ptr().as_imm())[].peer_addr(io)
        return rebind[ImmPointer[TcpStream, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where Self.S == TcpStream:
        if self._is_tls:
            return rebind[
                ImmPointer[TlsStream[TcpStream], origin_of(self._tls)]
            ](self._tls.unsafe_ptr().as_imm())[].local_addr(io)
        return rebind[ImmPointer[TcpStream, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].local_addr(io)

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read(io, buf)
        if self._io_timeout:
            var t = self._io_timeout
            return self.read_with(io, buf, t, StopToken())
        var n = self._plain.unsafe_ptr()[].read(io, buf)
        if n == 0 and len(buf) > 0:
            self._plain_eof = True
        return n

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
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read_with(
                io, buf, timeout, stop_token
            )
        var deadline_ns = _compute_deadline_ns(io, timeout)
        var n = _read_with_ctrl(
            self._plain.unsafe_ptr()[], io, buf, deadline_ns, stop_token
        )
        if n == 0 and len(buf) > 0:
            self._plain_eof = True
        return n

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write(io, data)
        if self._io_timeout:
            var t = self._io_timeout
            return self.write_with(io, data, t, StopToken())
        return self._plain.unsafe_ptr()[].write(io, data)

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_with(
                io, data, timeout, stop_token
            )
        var deadline_ns = _compute_deadline_ns(io, timeout)
        return _write_with_ctrl(
            self._plain.unsafe_ptr()[], io, data, deadline_ns, stop_token
        )

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            self._tls.unsafe_ptr()[].write_all(io, data, timeout, stop_token)
            return
        var eff_timeout = timeout if timeout else self._io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var off = 0
        var total = len(data)
        while off < total:
            if stop_token.stop_requested():
                raise IoError.STOPPED
            var n = _write_with_ctrl(
                self._plain.unsafe_ptr()[],
                io,
                data.unsafe_subspan(offset=off, length=total - off),
                deadline_ns,
                stop_token,
            )
            if n == 0:
                raise IoError.EOF
            off += n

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

    def write_chain_with[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_chain_with(
                io, chain, timeout, stop_token
            )
        var eff_timeout = timeout if timeout else self._io_timeout
        comptime if Self.S == TcpStream:
            return rebind[MutPointer[TcpStream, origin_of(self._plain)]](
                self._plain.unsafe_ptr()
            )[].write_chain_with(io, chain, eff_timeout, stop_token)
        elif Self.S == UnixStream:
            return rebind[MutPointer[UnixStream, origin_of(self._plain)]](
                self._plain.unsafe_ptr()
            )[].write_chain_with(io, chain, eff_timeout, stop_token)
        comptime if conforms_to(Self.S, AsyncWriteVectored):
            if not eff_timeout and not stop_token.stop_possible():
                return (
                    self._plain.unsafe_ptr()
                    .unsafe_bitcast[downcast[Self.S, AsyncWriteVectored]]()[]
                    .write_chain(io, chain)
                )
        return _write_chain_plain_fallback(
            self._plain.unsafe_ptr()[], io, chain, eff_timeout, stop_token
        )

    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_vectored(io, iovs)
        comptime if Self.S == TcpStream:
            return rebind[MutPointer[TcpStream, origin_of(self._plain)]](
                self._plain.unsafe_ptr()
            )[].write_vectored_with(io, iovs, self._io_timeout, StopToken())
        comptime if conforms_to(Self.S, AsyncWriteVectored):
            return (
                self._plain.unsafe_ptr()
                .unsafe_bitcast[downcast[Self.S, AsyncWriteVectored]]()[]
                .write_vectored(io, iovs)
            )
        return _write_vectored_plain_fallback(self, io, iovs)

    def probe_idle_healthy[
        I: Io
    ](mut self, mut io: I) -> Bool where Self.S == TcpStream:
        """Non-blocking idle keep-alive health probe built on `io.io_try_recv`.

        Works identically for both `Plain` and `Tls` variants across live OS
        proactors and `SimProactor` DST (zero allocations, zero `poll()`/sleep).
        Invariant: if unsolicited application data was present and this returns
        `False`, 1 byte has been consumed; callers must discard/close the
        connection whenever `probe_idle_healthy` returns `False`.
        """
        if self._closed:
            return False
        if self._is_tls:
            return rebind[
                MutPointer[TlsStream[TcpStream], origin_of(self._tls)]
            ](self._tls.unsafe_ptr())[].probe_idle_healthy(io)
        if self._plain_eof:
            return False
        var fd = self.fd()
        if fd < 0:
            return False
        var b = Array[UInt8, 1](fill=UInt8(0))
        try:
            var n = io.io_try_recv(
                fd,
                Pointer(to=b[0]).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
                1,
            )
            if n == 0:
                self._plain_eof = True
            return False
        except err:
            return err == IoError.AGAIN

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
        if self._is_tls:
            rebind[MutPointer[TlsStream[TcpStream], origin_of(self._tls)]](
                self._tls.unsafe_ptr()
            )[].abort_sync()
        else:
            comptime if CompilationTarget.is_macos() or CompilationTarget.is_linux():
                var tcp = rebind[MutPointer[TcpStream, origin_of(self._plain)]](
                    self._plain.unsafe_ptr()
                )
                if not tcp[]._closed and tcp[].fd >= 0:
                    _ = external_call["close", c_int](c_int(tcp[].fd))
                    tcp[]._closed = True

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            self._tls.unsafe_ptr()[].flush(io)
        else:
            self._plain.unsafe_ptr()[].flush(io)

    @inline(.always)
    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            self._tls.unsafe_ptr()[].shutdown_write(io)
        else:
            self._plain.unsafe_ptr()[].shutdown_write(io)

    @inline(.always)
    def close[I: Io](deinit self, mut io: I) raises IoError:
        self^.close(io, None)

    def close[
        I: Io
    ](deinit self, mut io: I, close_timeout: Optional[Duration]) raises IoError:
        if self._is_tls:
            var ts = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            if not self._closed:
                ts^.close(io, close_timeout)
            else:
                ts^.abort(io)
        else:
            var ps = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            if not self._closed:
                _close_underlying_stream(ps^, io)
            else:
                _drop_mov(ps^)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_tls:
            var ts = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            ts^.abort(io)
        else:
            var ps = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            _abort_underlying_stream(ps^, io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingMaybeTlsStream[
        io_origin=io_origin, S=Self.S, I=I
    ]:
        return ClosingMaybeTlsStream[io_origin=io_origin, S=Self.S, I=I](
            self^, io
        )

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        MaybeTlsReadHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
        MaybeTlsWriteHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
    ] where conforms_to(Self.S, SplittableStream):
        comptime R = downcast[Self.S, SplittableStream].ReadHalf
        comptime W = downcast[Self.S, SplittableStream].WriteHalf
        if self._closed:
            self^.abort(io)
            raise IoError.BADF
        if self._is_tls:
            var ts = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            var r_half, w_half = ts^.into_split(io)
            return (
                MaybeTlsReadHalf[R, W].tls(r_half^),
                MaybeTlsWriteHalf[R, W].tls(w_half^),
            )
        var ps = rebind_var[downcast[Self.S, SplittableStream]](
            self._plain.unsafe_ptr().unsafe_take_pointee()
        )
        var io_tout = self._io_timeout
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        var r_half, w_half = ps^.into_split(io)
        var mr = MaybeTlsReadHalf[R, W].plain(r_half^)
        var mw = MaybeTlsWriteHalf[R, W].plain(w_half^)
        mr.set_io_timeout(io_tout)
        mw.set_io_timeout(io_tout)
        return (mr^, mw^)


# ===-----------------------------------------------------------------------===#
# MaybeTlsStreamHandle & ClosingMaybeTlsStream
# ===-----------------------------------------------------------------------===#


struct MaybeTlsStreamHandle[
    S: AsyncRead & AsyncWrite & Movable, origin: MutOrigin
](TrivialRegisterPassable):
    var _ptr: MutPointer[MaybeTlsStream[Self.S], Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[MaybeTlsStream[Self.S], Self.origin]
    ):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] MaybeTlsStream[Self.S]:
        return self._ptr[]

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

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
    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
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
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingMaybeTlsStream[
    io_origin: MutOrigin,
    //,
    S: AsyncRead & AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingMaybeTlsStream must be consumed via `with s^.closing(io) as"
        " h:`, `.close()`, or `.abort()`"
    ),
    Movable,
):
    var stream: MaybeTlsStream[Self.S]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var stream: MaybeTlsStream[Self.S],
        ref[Self.io_origin] io: Self.I,
    ):
        self.stream = stream^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> MaybeTlsStreamHandle[Self.S, origin_of(self.stream)] __accesses(
        none Self.io_origin
    ):
        return MaybeTlsStreamHandle[Self.S, origin_of(self.stream)](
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
# MaybeTlsReadHalf / MaybeTlsWriteHalf & Linear Closing Guards
# ===-----------------------------------------------------------------------===#


struct MaybeTlsReadHalf[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    AsyncClose,
    AsyncRead,
    Deinitable where (
        conforms_to(R, Deinitable) and conforms_to(W, Deinitable)
    ) else (
        "Use `with rd^.closing(io) as r:` or `.close(io)` / `.abort(io)` on a"
        " `MaybeTlsReadHalf` wrapping a linear transport"
    ),
    Movable,
):
    var _is_tls: Bool
    var _plain_eof: Bool
    var _io_timeout: Optional[Duration]
    var _plain: MaybeUninit[Self.R]
    var _tls: MaybeUninit[TlsReadHalf[Self.R, Self.W]]

    def __init__(out self, *, var plain: Self.R):
        self._is_tls = False
        self._plain_eof = False
        self._io_timeout = None
        self._plain = MaybeUninit[Self.R](plain^)
        self._tls = MaybeUninit[TlsReadHalf[Self.R, Self.W]]()

    def __init__(out self, *, var tls: TlsReadHalf[Self.R, Self.W]):
        self._is_tls = True
        self._plain_eof = False
        self._io_timeout = None
        self._plain = MaybeUninit[Self.R]()
        self._tls = MaybeUninit[TlsReadHalf[Self.R, Self.W]](tls^)

    @staticmethod
    @inline(.always)
    def plain(var half: Self.R) -> Self:
        return Self(plain=half^)

    @staticmethod
    @inline(.always)
    def tls(var half: TlsReadHalf[Self.R, Self.W]) -> Self:
        return Self(tls=half^)

    def __init__(out self, *, deinit move: Self):
        self._is_tls = move._is_tls
        self._plain_eof = move._plain_eof
        self._io_timeout = move._io_timeout
        self._plain = MaybeUninit[Self.R]()
        self._tls = MaybeUninit[TlsReadHalf[Self.R, Self.W]]()
        if move._is_tls:
            self._tls.unsafe_write(move._tls.unsafe_ptr().unsafe_take_pointee())
        else:
            self._plain.unsafe_write(
                move._plain.unsafe_ptr().unsafe_take_pointee()
            )
        forget_deinit(move._plain^)
        forget_deinit(move._tls^)

    def __deinit__(
        deinit self,
    ) where conforms_to(Self.R, Deinitable) and conforms_to(Self.W, Deinitable):
        if self._is_tls:
            self._tls.unsafe_ptr().unsafe_deinit_pointee()
        else:
            self._plain.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._is_tls

    @inline(.always)
    def is_poisoned(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_poisoned()
        return False

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_tls_error()
        return TlsError.OK

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_read"
    ) -> TlsErrorContext:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_error_context(op)
        return TlsError.OK.with_context(op)

    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
        if self._is_tls:
            return Optional(self._tls.unsafe_ptr()[].connection_info())
        return None

    @inline(.always)
    def is_read_eof(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_read_eof()
        return self._plain_eof

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].selected_alpn()
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].server_name()
        )

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].cipher_name()
        )

    @inline(.always)
    def peer_verified(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_verified()
        return False

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version()
        return None

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version_name()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_resumed()
        return False

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_bytes[self_life](
            self._tls.unsafe_ptr().as_imm()[].peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_ocsp_response()
        return None

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self._io_timeout = timeout
        if self._is_tls:
            self._tls.unsafe_ptr()[].set_io_timeout(timeout)

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].fd()
        return rebind[ImmPointer[OwnedReadHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].fd

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].peer_addr(io)
        return rebind[ImmPointer[OwnedReadHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].local_addr(io)
        return rebind[ImmPointer[OwnedReadHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].local_addr(io)

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read(io, buf)
        if self._io_timeout:
            var t = self._io_timeout
            return self.read_with(io, buf, t, StopToken())
        var n = self._plain.unsafe_ptr()[].read(io, buf)
        if n == 0 and len(buf) > 0:
            self._plain_eof = True
        return n

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read_with(
                io, buf, timeout, stop_token
            )
        var deadline_ns = _compute_deadline_ns(io, timeout)
        var n = _read_with_ctrl(
            self._plain.unsafe_ptr()[], io, buf, deadline_ns, stop_token
        )
        if n == 0 and len(buf) > 0:
            self._plain_eof = True
        return n

    @inline(.always)
    def _into_tls(deinit self) -> TlsReadHalf[Self.R, Self.W]:
        var tr = self._tls.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        return tr^

    @inline(.always)
    def _into_plain(deinit self) -> Self.R:
        var pr = self._plain.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        return pr^

    def reunite(
        deinit self, var write_half: MaybeTlsWriteHalf[Self.R, Self.W]
    ) raises TlsError -> MaybeTlsStream[TcpStream] where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls != write_half._is_tls:
            if self._is_tls:
                self^._into_tls()._drop_core_ref()
                var pw = rebind_var[OwnedWriteHalf](write_half^._into_plain())
                _ = pw^
            else:
                var pr = rebind_var[OwnedReadHalf](self^._into_plain())
                _ = pr^
                write_half^._into_tls()._drop_core_ref()
            raise TlsError.NOT_SPLITTABLE
        if self._is_tls:
            var tr = self^._into_tls()
            var tw = write_half^._into_tls()
            return MaybeTlsStream[TcpStream].tls(tr^.reunite(tw^))
        var io_tout = self._io_timeout
        var pr = rebind_var[OwnedReadHalf](self^._into_plain())
        var pw = rebind_var[OwnedWriteHalf](write_half^._into_plain())
        try:
            var ms = MaybeTlsStream[TcpStream].plain(pr^.reunite(pw^))
            ms.set_io_timeout(io_tout)
            return ms^
        except err:
            raise TlsError.from_io_error(rebind_var[IoError](err))

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if self._is_tls:
            var tr = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            tr^.close(io)
        else:
            var pr = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            _close_read_half(pr^, io)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_tls:
            var tr = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            tr^.abort(io)
        else:
            var pr = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            try:
                _close_read_half(pr^, io)
            except:
                pass

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingMaybeTlsReadHalf[
        io_origin=io_origin, R=Self.R, W=Self.W, I=I
    ]:
        return ClosingMaybeTlsReadHalf[
            io_origin=io_origin, R=Self.R, W=Self.W, I=I
        ](self^, io)


struct MaybeTlsWriteHalf[R: AsyncRead & Movable, W: AsyncWrite & Movable](
    AsyncClose,
    AsyncWrite,
    AsyncWriteVectored,
    Deinitable where (
        conforms_to(R, Deinitable) and conforms_to(W, Deinitable)
    ) else (
        "Use `with wr^.closing(io) as w:` or `.close(io)` / `.abort(io)` on a"
        " `MaybeTlsWriteHalf` wrapping a linear transport"
    ),
    Movable,
):
    var _is_tls: Bool
    var _io_timeout: Optional[Duration]
    var _plain: MaybeUninit[Self.W]
    var _tls: MaybeUninit[TlsWriteHalf[Self.R, Self.W]]

    def __init__(out self, *, var plain: Self.W):
        self._is_tls = False
        self._io_timeout = None
        self._plain = MaybeUninit[Self.W](plain^)
        self._tls = MaybeUninit[TlsWriteHalf[Self.R, Self.W]]()

    def __init__(out self, *, var tls: TlsWriteHalf[Self.R, Self.W]):
        self._is_tls = True
        self._io_timeout = None
        self._plain = MaybeUninit[Self.W]()
        self._tls = MaybeUninit[TlsWriteHalf[Self.R, Self.W]](tls^)

    @staticmethod
    @inline(.always)
    def plain(var half: Self.W) -> Self:
        return Self(plain=half^)

    @staticmethod
    @inline(.always)
    def tls(var half: TlsWriteHalf[Self.R, Self.W]) -> Self:
        return Self(tls=half^)

    def __init__(out self, *, deinit move: Self):
        self._is_tls = move._is_tls
        self._io_timeout = move._io_timeout
        self._plain = MaybeUninit[Self.W]()
        self._tls = MaybeUninit[TlsWriteHalf[Self.R, Self.W]]()
        if move._is_tls:
            self._tls.unsafe_write(move._tls.unsafe_ptr().unsafe_take_pointee())
        else:
            self._plain.unsafe_write(
                move._plain.unsafe_ptr().unsafe_take_pointee()
            )
        forget_deinit(move._plain^)
        forget_deinit(move._tls^)

    def __deinit__(
        deinit self,
    ) where conforms_to(Self.R, Deinitable) and conforms_to(Self.W, Deinitable):
        if self._is_tls:
            self._tls.unsafe_ptr().unsafe_deinit_pointee()
        else:
            self._plain.unsafe_ptr().unsafe_deinit_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._is_tls

    @inline(.always)
    def is_poisoned(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_poisoned()
        return False

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_tls_error()
        return TlsError.OK

    @inline(.never)
    def last_error_context(
        self, op: StaticString = "tls_write"
    ) -> TlsErrorContext:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].last_error_context(op)
        return TlsError.OK.with_context(op)

    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
        if self._is_tls:
            return Optional(self._tls.unsafe_ptr()[].connection_info())
        return None

    @inline(.always)
    def is_read_eof(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_read_eof()
        return False

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].selected_alpn()
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].server_name()
        )

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_str[self_life](
            self._tls.unsafe_ptr().as_imm()[].cipher_name()
        )

    @inline(.always)
    def peer_verified(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_verified()
        return False

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version()
        return None

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].protocol_version_name()
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].is_resumed()
        return False

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        if not self._is_tls:
            return None
        return _reborrow_bytes[self_life](
            self._tls.unsafe_ptr().as_imm()[].peer_ocsp_response_bytes()
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].peer_ocsp_response()
        return None

    @inline(.always)
    def set_io_timeout(mut self, timeout: Optional[Duration]):
        self._io_timeout = timeout
        if self._is_tls:
            self._tls.unsafe_ptr()[].set_io_timeout(timeout)

    @inline(.always)
    def fd(
        self,
    ) -> Int32 where Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf:
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].fd()
        return rebind[ImmPointer[OwnedWriteHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].fd

    @inline(.always)
    def peer_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].peer_addr(io)
        return rebind[ImmPointer[OwnedWriteHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].peer_addr(io)

    @inline(.always)
    def local_addr[
        I: Io
    ](self, mut io: I) raises IoError -> SockAddr where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls:
            return rebind[
                ImmPointer[
                    TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    origin_of(self._tls),
                ]
            ](self._tls.unsafe_ptr().as_imm())[].local_addr(io)
        return rebind[ImmPointer[OwnedWriteHalf, origin_of(self._plain)]](
            self._plain.unsafe_ptr().as_imm()
        )[].local_addr(io)

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write(io, data)
        if self._io_timeout:
            var t = self._io_timeout
            return self.write_with(io, data, t, StopToken())
        return self._plain.unsafe_ptr()[].write(io, data)

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_with(
                io, data, timeout, stop_token
            )
        var deadline_ns = _compute_deadline_ns(io, timeout)
        return _write_with_ctrl(
            self._plain.unsafe_ptr()[], io, data, deadline_ns, stop_token
        )

    def write_all[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError:
        if self._is_tls:
            self._tls.unsafe_ptr()[].write_all(io, data, timeout, stop_token)
            return
        var eff_timeout = timeout if timeout else self._io_timeout
        var deadline_ns = _compute_deadline_ns(io, eff_timeout)
        var off = 0
        var total = len(data)
        while off < total:
            if stop_token.stop_requested():
                raise IoError.STOPPED
            var n = _write_with_ctrl(
                self._plain.unsafe_ptr()[],
                io,
                data.unsafe_subspan(offset=off, length=total - off),
                deadline_ns,
                stop_token,
            )
            if n == 0:
                raise IoError.EOF
            off += n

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

    def write_chain_with[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_chain_with(
                io, chain, timeout, stop_token
            )
        var eff_timeout = timeout if timeout else self._io_timeout
        comptime if Self.W == OwnedWriteHalf:
            return rebind[MutPointer[OwnedWriteHalf, origin_of(self._plain)]](
                self._plain.unsafe_ptr()
            )[].write_chain_with(io, chain, eff_timeout, stop_token)
        comptime if conforms_to(Self.W, AsyncWriteVectored):
            if not eff_timeout and not stop_token.stop_possible():
                return (
                    self._plain.unsafe_ptr()
                    .unsafe_bitcast[downcast[Self.W, AsyncWriteVectored]]()[]
                    .write_chain(io, chain)
                )
        return _write_chain_plain_fallback(
            self._plain.unsafe_ptr()[], io, chain, eff_timeout, stop_token
        )

    def write_vectored[
        I: Io
    ](mut self, mut io: I, iovs: Span[iovec, _]) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_vectored(io, iovs)
        comptime if Self.W == OwnedWriteHalf:
            return rebind[MutPointer[OwnedWriteHalf, origin_of(self._plain)]](
                self._plain.unsafe_ptr()
            )[].write_vectored_with(io, iovs, self._io_timeout, StopToken())
        comptime if conforms_to(Self.W, AsyncWriteVectored):
            return (
                self._plain.unsafe_ptr()
                .unsafe_bitcast[downcast[Self.W, AsyncWriteVectored]]()[]
                .write_vectored(io, iovs)
            )
        return _write_vectored_plain_fallback(self, io, iovs)

    @inline(.always)
    def flush[I: Io](mut self, mut io: I) raises IoError:
        if self._is_tls:
            self._tls.unsafe_ptr()[].flush(io)
        else:
            self._plain.unsafe_ptr()[].flush(io)

    @inline(.always)
    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        if self._is_tls:
            self._tls.unsafe_ptr()[].shutdown_write(io)
        else:
            self._plain.unsafe_ptr()[].shutdown_write(io)

    @inline(.always)
    def _into_tls(deinit self) -> TlsWriteHalf[Self.R, Self.W]:
        var tw = self._tls.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        return tw^

    @inline(.always)
    def _into_plain(deinit self) -> Self.W:
        var pw = self._plain.unsafe_ptr().unsafe_take_pointee()
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        return pw^

    @inline(.always)
    def reunite(
        deinit self, var read_half: MaybeTlsReadHalf[Self.R, Self.W]
    ) raises TlsError -> MaybeTlsStream[TcpStream] where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        return read_half^.reunite(self^)

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if self._is_tls:
            var tw = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            tw^.close(io)
        else:
            var pw = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            _close_write_half(pw^, io)

    def abort[I: Io](deinit self, mut io: I):
        if self._is_tls:
            var tw = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            tw^.abort(io)
        else:
            var pw = self._plain.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            try:
                _close_write_half(pw^, io)
            except:
                pass

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingMaybeTlsWriteHalf[
        io_origin=io_origin, R=Self.R, W=Self.W, I=I
    ]:
        return ClosingMaybeTlsWriteHalf[
            io_origin=io_origin, R=Self.R, W=Self.W, I=I
        ](self^, io)


struct MaybeTlsReadHalfHandle[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, origin: MutOrigin
](TrivialRegisterPassable):
    var _ptr: MutPointer[MaybeTlsReadHalf[Self.R, Self.W], Self.origin]

    @inline(.always)
    def __init__(
        out self, ptr: MutPointer[MaybeTlsReadHalf[Self.R, Self.W], Self.origin]
    ):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] MaybeTlsReadHalf[Self.R, Self.W]:
        return self._ptr[]

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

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
    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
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


struct MaybeTlsWriteHalfHandle[
    R: AsyncRead & Movable, W: AsyncWrite & Movable, origin: MutOrigin
](TrivialRegisterPassable):
    var _ptr: MutPointer[MaybeTlsWriteHalf[Self.R, Self.W], Self.origin]

    @inline(.always)
    def __init__(
        out self,
        ptr: MutPointer[MaybeTlsWriteHalf[Self.R, Self.W], Self.origin],
    ):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] MaybeTlsWriteHalf[Self.R, Self.W]:
        return self._ptr[]

    @inline(.always)
    def is_tls(self) -> Bool:
        return self._ptr[].is_tls()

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
    def connection_info(self) raises TlsError -> Optional[TlsConnectionInfo]:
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
    def shutdown_write[I: Io](self, mut io: I) raises IoError:
        self._ptr[].shutdown_write(io)


struct ClosingMaybeTlsReadHalf[
    io_origin: MutOrigin,
    //,
    R: AsyncRead & Movable,
    W: AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingMaybeTlsReadHalf must be consumed via `with rd^.closing(io) as"
        " r:`, `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: MaybeTlsReadHalf[Self.R, Self.W]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var half: MaybeTlsReadHalf[Self.R, Self.W],
        ref[Self.io_origin] io: Self.I,
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> MaybeTlsReadHalfHandle[
        Self.R, Self.W, origin_of(self.half)
    ] __accesses(none Self.io_origin):
        return MaybeTlsReadHalfHandle[Self.R, Self.W, origin_of(self.half)](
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


struct ClosingMaybeTlsWriteHalf[
    io_origin: MutOrigin,
    //,
    R: AsyncRead & Movable,
    W: AsyncWrite & Movable,
    I: Io,
](
    not Deinitable else (
        "ClosingMaybeTlsWriteHalf must be consumed via `with wr^.closing(io) as"
        " w:`, `.close()`, or `.abort()`"
    ),
    Movable,
):
    var half: MaybeTlsWriteHalf[Self.R, Self.W]
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var half: MaybeTlsWriteHalf[Self.R, Self.W],
        ref[Self.io_origin] io: Self.I,
    ):
        self.half = half^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> MaybeTlsWriteHalfHandle[
        Self.R, Self.W, origin_of(self.half)
    ] __accesses(none Self.io_origin):
        return MaybeTlsWriteHalfHandle[Self.R, Self.W, origin_of(self.half)](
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
