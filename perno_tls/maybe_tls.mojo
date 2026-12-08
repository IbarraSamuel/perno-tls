"""Zero-vtable `MaybeTlsStream[S]` (`Plain | Tls`), linear `ClosingMaybeTlsStream`, and split halves."""

from std.collections import Array
from std.memory import MaybeUninit, MutPointer, Pointer

from perno.bytes import BufChain
from perno.core.duration import Duration
from perno.core.error import IoError
from perno.core.stop import StopToken
from perno.io.stream import AsyncRead, AsyncWrite
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf, TcpStream
from perno.io.traits import Io
from perno.sys.socket import iovec
from perno_tls._compat import downcast, forget_deinit, rebind_var
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.session import TlsConnectionInfo
from perno_tls.stream import (
    SplittableStream,
    TlsReadHalf,
    TlsStream,
    TlsWriteHalf,
    _abort_underlying_stream,
    _close_read_half,
    _close_underlying_stream,
    _close_write_half,
    _drop_mov,
)


struct MaybeTlsStream[S: AsyncRead & AsyncWrite & Movable](
    AsyncRead,
    AsyncWrite,
    Deinitable where conforms_to(S, Deinitable) else (
        "Use `with stream^.closing(io) as s:` or `.close(io)` / `.abort(io)` on"
        " a `MaybeTlsStream` wrapping a linear transport"
    ),
    Movable,
):
    """Zero-vtable tagged union over a plain `S` or TLS-encrypted `TlsStream[S]`.
    """

    var _is_tls: Bool
    var _closed: Bool
    var _plain: MaybeUninit[Self.S]
    var _tls: MaybeUninit[TlsStream[Self.S]]

    def __init__(out self, *, var plain: Self.S):
        self._is_tls = False
        self._closed = False
        self._plain = MaybeUninit[Self.S](plain^)
        self._tls = MaybeUninit[TlsStream[Self.S]]()

    def __init__(out self, *, var tls: TlsStream[Self.S]):
        self._is_tls = True
        self._closed = False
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
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read(io, buf)
        return self._plain.unsafe_ptr()[].read(io, buf)

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        if self._closed:
            raise IoError.BADF
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write(io, data)
        return self._plain.unsafe_ptr()[].write(io, data)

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
        var off = 0
        var total = len(data)
        while off < total:
            if stop_token.stop_requested():
                raise IoError.STOPPED
            var n = self._plain.unsafe_ptr()[].write(
                io, data.unsafe_subspan(offset=off, length=total - off)
            )
            if n == 0:
                raise IoError.EOF
            off += n

    def write_chain[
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
            return self._tls.unsafe_ptr()[].write_chain(
                io, chain, timeout, stop_token
            )
        var total = 0
        var iovs = Array[iovec, 16](fill=iovec())
        var iov_ptr = Pointer(to=iovs[0]).unsafe_origin_cast[
            MutUntrackedOrigin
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
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )
                var seg_off = 0
                while seg_off < seg_len:
                    if stop_token.stop_requested():
                        raise IoError.STOPPED
                    var sub = Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=seg_ptr.unsafe_offset(seg_off),
                        length=seg_len - seg_off,
                    )
                    var n = self._plain.unsafe_ptr()[].write(io, sub)
                    if n == 0:
                        raise IoError.EOF
                    seg_off += n
                    total += n
                    chain.advance(n)
                idx += 1
        return total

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

    def close[
        I: Io
    ](
        deinit self, mut io: I, close_timeout: Optional[Duration] = None
    ) raises IoError:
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

    def into_split(
        deinit self,
    ) raises TlsError -> Tuple[
        MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf],
        MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
    ] where Self.S == TcpStream and not conforms_to(Self.S, SplittableStream):
        if self._is_tls:
            var ts = rebind_var[TlsStream[TcpStream]](
                self._tls.unsafe_ptr().unsafe_take_pointee()
            )
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            var r_half, w_half = ts^.into_split()
            return (
                MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf].tls(r_half^),
                MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf].tls(w_half^),
            )
        var ps = rebind_var[TcpStream](
            self._plain.unsafe_ptr().unsafe_take_pointee()
        )
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        var r_half, w_half = ps^.into_split()
        return (
            MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf].plain(r_half^),
            MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf].plain(w_half^),
        )

    def into_split(
        deinit self,
    ) raises TlsError -> Tuple[
        MaybeTlsReadHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
        MaybeTlsWriteHalf[
            downcast[Self.S, SplittableStream].ReadHalf,
            downcast[Self.S, SplittableStream].WriteHalf,
        ],
    ] where (conforms_to(Self.S, SplittableStream) and Self.S != TcpStream):
        comptime R = downcast[Self.S, SplittableStream].ReadHalf
        comptime W = downcast[Self.S, SplittableStream].WriteHalf
        if self._is_tls:
            var ts = self._tls.unsafe_ptr().unsafe_take_pointee()
            forget_deinit(self._plain^)
            forget_deinit(self._tls^)
            var r_half, w_half = ts^.into_split()
            return (
                MaybeTlsReadHalf[R, W].tls(r_half^),
                MaybeTlsWriteHalf[R, W].tls(w_half^),
            )
        var ps = rebind_var[downcast[Self.S, SplittableStream]](
            self._plain.unsafe_ptr().unsafe_take_pointee()
        )
        forget_deinit(self._plain^)
        forget_deinit(self._tls^)
        var r_half, w_half = ps^.into_split()
        return (
            MaybeTlsReadHalf[R, W].plain(r_half^),
            MaybeTlsWriteHalf[R, W].plain(w_half^),
        )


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
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)

    @inline(.always)
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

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
    AsyncRead, Deinitable, Movable
):
    var _is_tls: Bool
    var _plain: MaybeUninit[Self.R]
    var _tls: MaybeUninit[TlsReadHalf[Self.R, Self.W]]

    def __init__(out self, *, var plain: Self.R):
        self._is_tls = False
        self._plain = MaybeUninit[Self.R](plain^)
        self._tls = MaybeUninit[TlsReadHalf[Self.R, Self.W]]()

    def __init__(out self, *, var tls: TlsReadHalf[Self.R, Self.W]):
        self._is_tls = True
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

    def __deinit__(deinit self):
        if self._is_tls:
            self._tls.unsafe_ptr().unsafe_deinit_pointee()
        else:
            comptime if conforms_to(Self.R, Deinitable):
                self._plain.unsafe_ptr().unsafe_bitcast[
                    downcast[Self.R, Deinitable]
                ]().unsafe_deinit_pointee()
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

    @inline(.always)
    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].read(io, buf)
        return self._plain.unsafe_ptr()[].read(io, buf)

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
        var self, var write_half: MaybeTlsWriteHalf[Self.R, Self.W]
    ) raises TlsError -> MaybeTlsStream[TcpStream] where (
        Self.R == OwnedReadHalf and Self.W == OwnedWriteHalf
    ):
        if self._is_tls != write_half._is_tls:
            raise TlsError.NOT_SPLITTABLE
        if self._is_tls:
            var tr = self^._into_tls()
            var tw = write_half^._into_tls()
            return MaybeTlsStream[TcpStream].tls(tr^.reunite(tw^))
        var pr = rebind_var[OwnedReadHalf](self^._into_plain())
        var pw = rebind_var[OwnedWriteHalf](write_half^._into_plain())
        try:
            return MaybeTlsStream[TcpStream].plain(pr^.reunite(pw^))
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
    AsyncWrite, Deinitable, Movable
):
    var _is_tls: Bool
    var _plain: MaybeUninit[Self.W]
    var _tls: MaybeUninit[TlsWriteHalf[Self.R, Self.W]]

    def __init__(out self, *, var plain: Self.W):
        self._is_tls = False
        self._plain = MaybeUninit[Self.W](plain^)
        self._tls = MaybeUninit[TlsWriteHalf[Self.R, Self.W]]()

    def __init__(out self, *, var tls: TlsWriteHalf[Self.R, Self.W]):
        self._is_tls = True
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

    def __deinit__(deinit self):
        if self._is_tls:
            self._tls.unsafe_ptr().unsafe_deinit_pointee()
        else:
            comptime if conforms_to(Self.W, Deinitable):
                self._plain.unsafe_ptr().unsafe_bitcast[
                    downcast[Self.W, Deinitable]
                ]().unsafe_deinit_pointee()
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

    @inline(.always)
    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write(io, data)
        return self._plain.unsafe_ptr()[].write(io, data)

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
        var off = 0
        var total = len(data)
        while off < total:
            if stop_token.stop_requested():
                raise IoError.STOPPED
            var n = self._plain.unsafe_ptr()[].write(
                io, data.unsafe_subspan(offset=off, length=total - off)
            )
            if n == 0:
                raise IoError.EOF
            off += n

    def write_chain[
        I: Io
    ](
        mut self,
        mut io: I,
        mut chain: BufChain,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        if self._is_tls:
            return self._tls.unsafe_ptr()[].write_chain(
                io, chain, timeout, stop_token
            )
        var total = 0
        var iovs = Array[iovec, 16](fill=iovec())
        var iov_ptr = Pointer(to=iovs[0]).unsafe_origin_cast[
            MutUntrackedOrigin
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
                    .unsafe_origin_cast[ImmUntrackedOrigin]()
                )
                var seg_off = 0
                while seg_off < seg_len:
                    if stop_token.stop_requested():
                        raise IoError.STOPPED
                    var sub = Span[UInt8, ImmUntrackedOrigin](
                        unsafe_ptr=seg_ptr.unsafe_offset(seg_off),
                        length=seg_len - seg_off,
                    )
                    var n = self._plain.unsafe_ptr()[].write(io, sub)
                    if n == 0:
                        raise IoError.EOF
                    seg_off += n
                    total += n
                    chain.advance(n)
                idx += 1
        return total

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
        var self, var read_half: MaybeTlsReadHalf[Self.R, Self.W]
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
    def read[
        I: Io
    ](self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        return self._ptr[].read(io, buf)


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
    def write[
        I: Io
    ](self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return self._ptr[].write(io, data)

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
