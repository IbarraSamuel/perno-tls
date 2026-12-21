"""`TlsListener`, `TlsIncoming`, `TlsListenerHandle`, and linear `ClosingTlsListener`."""

from std.memory import MutPointer, Pointer

from perno import Duration, IoError, SockAddr, StopToken, TcpListener, TcpStream
from perno.spi import AsyncClose, Io
from perno_tls.acceptor import TlsAcceptor
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.stream import ClosingTlsStream, TlsStream


struct TlsIncoming(Movable):
    """Accepted TCP socket ready for off-accept-loop TLS handshaking."""

    var tcp: TcpStream
    var peer_addr: SockAddr
    var acceptor: TlsAcceptor
    var default_timeout: Optional[Duration]

    def __init__(
        out self,
        var tcp: TcpStream,
        peer_addr: SockAddr,
        var acceptor: TlsAcceptor,
        default_timeout: Optional[Duration] = None,
    ):
        self.tcp = tcp^
        self.peer_addr = peer_addr.copy()
        self.acceptor = acceptor^
        self.default_timeout = default_timeout

    def __init__(out self, *, deinit move: Self):
        self.tcp = move.tcp^
        self.peer_addr = move.peer_addr^
        self.acceptor = move.acceptor^
        self.default_timeout = move.default_timeout

    def handshake[
        I: Io,
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[TcpStream]:
        """Completes the TLS handshake; closes `tcp` on any error, timeout, or cancellation.
        """
        var eff_timeout = timeout if timeout else self.default_timeout
        return self.acceptor.accept(
            io, self.tcp^, eff_timeout, stop_token, err_ctx
        )

    def handshake[
        I: Io,
    ](
        deinit self,
        mut io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[TcpStream]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        return self^.handshake(
            io,
            timeout,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUntrackedOrigin]()),
        )

    def handshake_closing[
        io_origin: MutOrigin,
        //,
        I: Io,
    ](
        deinit self,
        ref[io_origin] io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUntrackedOrigin]
        ] = None,
    ) raises TlsError -> ClosingTlsStream[
        io_origin=io_origin, S=TcpStream, I=I
    ]:
        """Completes the TLS handshake and wraps the stream in a linear `ClosingTlsStream`.
        """
        var tls = self^.handshake(io, timeout, stop_token, err_ctx)
        return tls^.closing(io)

    def handshake_closing[
        io_origin: MutOrigin,
        //,
        I: Io,
    ](
        deinit self,
        ref[io_origin] io: I,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> ClosingTlsStream[
        io_origin=io_origin, S=TcpStream, I=I
    ]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        var tls = self^.handshake(
            io,
            timeout,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUntrackedOrigin]()),
        )
        return tls^.closing(io)

    def abort[I: Io](deinit self, mut io: I):
        """Closes the underlying `TcpStream` without running a TLS handshake."""
        try:
            self.tcp^.close(io)
        except:
            pass


struct TlsListener(AsyncClose, Movable):
    """TCP listener paired with a `TlsAcceptor`, supporting decoupled `accept_incoming`.
    """

    var tcp_listener: TcpListener
    var acceptor: TlsAcceptor
    var handshake_timeout: Optional[Duration]
    var _closed: Bool

    def __init__(
        out self,
        var tcp_listener: TcpListener,
        var acceptor: TlsAcceptor,
        handshake_timeout: Optional[Duration] = None,
    ):
        self.tcp_listener = tcp_listener^
        self.acceptor = acceptor^
        self.handshake_timeout = handshake_timeout
        self._closed = False

    def __init__(out self, *, deinit move: Self):
        self.tcp_listener = move.tcp_listener^
        self.acceptor = move.acceptor^
        self.handshake_timeout = move.handshake_timeout
        self._closed = move._closed

    @staticmethod
    def bind[
        I: Io
    ](
        mut io: I,
        addr: SockAddr,
        acceptor: TlsAcceptor,
        reuse_port: Bool = True,
        backlog: Int32 = 128,
        handshake_timeout: Optional[Duration] = None,
    ) raises IoError -> Self:
        var tcp_l = TcpListener.bind(io, addr, reuse_port, backlog)
        return Self(tcp_l^, acceptor.copy(), handshake_timeout)

    @inline(.always)
    def fd(self) -> Int32:
        return self.tcp_listener.fd

    @inline(.always)
    def local_addr(self) raises IoError -> SockAddr:
        return self.tcp_listener.local_addr()

    def accept_incoming[
        I: Io
    ](
        mut self, mut io: I, stop_token: StopToken = StopToken()
    ) raises IoError -> Tuple[TlsIncoming, SockAddr]:
        """Accepts a TCP socket + peer address without running the TLS handshake on the accept loop.
        """
        if self._closed:
            raise IoError.BADF
        if stop_token.stop_requested():
            raise IoError.STOPPED
        var tcp = self.tcp_listener.accept_stoppable(
            io, stop_token
        ) if stop_token.stop_possible() else self.tcp_listener.accept(io)
        var peer: SockAddr
        try:
            peer = tcp.peer_addr(io)
        except err:
            try:
                tcp^.close(io)
            except:
                pass
            raise err
        var inc = TlsIncoming(
            tcp^, peer, self.acceptor.copy(), self.handshake_timeout
        )
        return (inc^, peer^)

    def accept[
        I: Io,
    ](
        mut self,
        mut io: I,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[TcpStream]:
        """Accepts a TCP socket and completes the TLS handshake (closes FD on failure).
        """
        var incoming: TlsIncoming
        try:
            var inc, _ = self.accept_incoming(io, stop_token)
            incoming = inc^
        except err:
            var mapped = TlsError.from_io_error(err)
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.acceptor.backend().error_context(
                    mapped, "tls_listener_accept"
                )
            raise mapped
        return incoming^.handshake(
            io, self.handshake_timeout, stop_token, err_ctx
        )

    def accept[
        I: Io,
    ](
        mut self,
        mut io: I,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[TcpStream]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        return self.accept(
            io,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUntrackedOrigin]()),
        )

    def close[I: Io](deinit self, mut io: I) raises IoError:
        if not self._closed:
            self.tcp_listener^.close(io)

    @inline(.always)
    def closing[
        io_origin: MutOrigin, //, I: Io
    ](var self, ref[io_origin] io: I) -> ClosingTlsListener[
        io_origin=io_origin, I=I
    ]:
        return ClosingTlsListener[io_origin=io_origin, I=I](self^, io)


struct TlsListenerHandle[origin: MutOrigin](TrivialRegisterPassable):
    """Zero-cost 8-byte `[]`-free forwarding view over a guarded `TlsListener`.
    """

    var _ptr: MutPointer[TlsListener, Self.origin]

    @inline(.always)
    def __init__(out self, ptr: MutPointer[TlsListener, Self.origin]):
        self._ptr = ptr

    @inline(.always)
    def __getitem__(self) -> ref[Self.origin] TlsListener:
        return self._ptr[]

    @inline(.always)
    def fd(self) -> Int32:
        return self._ptr[].fd()

    @inline(.always)
    def local_addr(self) raises IoError -> SockAddr:
        return self._ptr[].local_addr()

    @inline(.always)
    def accept_incoming[
        I: Io
    ](
        self, mut io: I, stop_token: StopToken = StopToken()
    ) raises IoError -> Tuple[TlsIncoming, SockAddr]:
        return self._ptr[].accept_incoming(io, stop_token)

    @inline(.always)
    def accept[
        I: Io,
    ](
        self,
        mut io: I,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[TcpStream]:
        return self._ptr[].accept(io, stop_token, err_ctx)

    @inline(.always)
    def accept[
        I: Io,
    ](
        self,
        mut io: I,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[TcpStream]:
        return self._ptr[].accept(
            io,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUntrackedOrigin]()),
        )


struct ClosingTlsListener[io_origin: MutOrigin, //, I: Io](
    not Deinitable else (
        "ClosingTlsListener must be consumed via `with listener^.closing(io)"
        " as l:` or `.close()`"
    ),
    Movable,
):
    var listener: TlsListener
    var _io: MutPointer[Self.I, Self.io_origin]

    @inline(.always)
    def __init__(
        out self,
        var listener: TlsListener,
        ref[Self.io_origin] io: Self.I,
    ):
        self.listener = listener^
        self._io = Pointer(to=io)

    @inline(.always)
    def __enter__(
        mut self,
    ) -> TlsListenerHandle[origin_of(self.listener)] __accesses(
        none Self.io_origin
    ):
        return TlsListenerHandle[origin_of(self.listener)](
            Pointer(to=self.listener)
        )

    @inline(.always)
    def close(deinit self) raises IoError:
        self.listener^.close(self._io[])

    @inline(.always)
    def __exit__(deinit self):
        try:
            self.listener^.close(self._io[])
        except:
            pass
