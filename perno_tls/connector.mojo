"""`Send + Copyable` client `TlsConnector` with bounded LRU+TTL `SessionCache`."""

from std.atomic import Atomic
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)

from perno import Duration, IoError, SockAddr, StopToken, TcpStream
from perno.spi import AsyncRead, AsyncWrite, Io, Send, Sync
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.config import SessionCacheMode, TlsClientConfig
from perno_tls.context import ClientSslCtxOwner
from perno_tls.error import TlsError, TlsErrorContext
from perno_tls.session import (
    ClientSslCtxGuard,
    TlsSession,
    _tls_wall_now_secs,
)
from perno_tls.session_cache import (
    SessionCache,
    format_alpn_csv,
    make_session_cache_key,
)
from perno_tls.stats import TlsRuntimeStats, TlsStatsCollector
from perno_tls.stream import TlsStream, _abort_underlying_stream


struct _ConnectorBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var backend: OpenSsl3Backend
    var config: TlsClientConfig
    var session_cache: Optional[SessionCache]
    var ctx_guard: ClientSslCtxGuard
    var alpn_csv: String
    var stats: Optional[TlsStatsCollector]

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        var config: TlsClientConfig,
        var session_cache: Optional[SessionCache],
        var ctx_guard: ClientSslCtxGuard,
        var alpn_csv: String,
        var stats: Optional[TlsStatsCollector],
    ):
        self.refs = Atomic[UInt64](UInt64(1))
        self.backend = backend^
        self.config = config^
        self.session_cache = session_cache^
        self.ctx_guard = ctx_guard^
        self.alpn_csv = alpn_csv^
        self.stats = stats^


def _alloc_connector_box_with_guard(
    var backend: OpenSsl3Backend,
    var config: TlsClientConfig,
    var session_cache: Optional[SessionCache],
    var ctx_guard: ClientSslCtxGuard,
    var alpn_csv: String,
    var stats: Optional[TlsStatsCollector],
) -> MutPointer[_ConnectorBox, MutUnsafeUntrackedOrigin]:
    var layout = Layout[_ConnectorBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    def _init_one() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_one)
    Pointer(to=ptr[].backend).unsafe_write(backend^)
    Pointer(to=ptr[].config).unsafe_write(config^)
    Pointer(to=ptr[].session_cache).unsafe_write(session_cache^)
    Pointer(to=ptr[].ctx_guard).unsafe_write(ctx_guard^)
    Pointer(to=ptr[].alpn_csv).unsafe_write(alpn_csv^)
    Pointer(to=ptr[].stats).unsafe_write(stats^)
    return ptr


def _alloc_connector_box(
    var backend: OpenSsl3Backend,
    var config: TlsClientConfig,
    var session_cache: Optional[SessionCache],
    var stats: Optional[TlsStatsCollector] = None,
) raises TlsError -> MutPointer[_ConnectorBox, MutUnsafeUntrackedOrigin]:
    config.validate()
    var owner = ClientSslCtxOwner.build(backend, config, session_cache.copy())
    var ctx_guard = ClientSslCtxGuard(owner^)
    var alpn_csv = format_alpn_csv(config.tls_config.alpn_protocols)
    var eff_stats = stats^
    if not eff_stats and config.tls_config.enable_stats:
        eff_stats = Optional(TlsStatsCollector())
    return _alloc_connector_box_with_guard(
        backend^, config^, session_cache^, ctx_guard^, alpn_csv^, eff_stats^
    )


@inline(.always)
def _release_connector_box(
    box: MutPointer[_ConnectorBox, MutUnsafeUntrackedOrigin],
):
    if box[].refs.fetch_sub[ordering=.acquire_release](UInt64(1)) == UInt64(1):
        box.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[_ConnectorBox](
                unsafe_owned_ptr=box
            ).unsafe_with_layout(Layout[_ConnectorBox].single())
        )


struct TlsConnector(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe, `Send + Copyable` TLS client connector with bounded `SessionCache`.

    Supports both shared (`SessionCacheMode.SHARED`) and zero-lock per-shard
    (`with_shard_local_cache()`) session resumption.
    """

    var _box: MutPointer[_ConnectorBox, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        var config: TlsClientConfig = TlsClientConfig(),
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError:
        config.validate()
        var be: OpenSsl3Backend
        if case .some(ref explicit_be) = backend:
            be = explicit_be.copy()
        elif case .some(ref rs) = config.root_store:
            be = rs.backend()
        elif case .some(ref cc) = config.client_cert:
            be = cc.backend()
        else:
            be = OpenSsl3Backend.shared()
        var sc: Optional[SessionCache] = None
        if (
            config.session_cache.max_entries > 0
            and config.session_cache.ttl.as_ns() > 0
        ):
            sc = Optional(SessionCache(be, config.session_cache))
        self._box = _alloc_connector_box(be^, config^, sc^)

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        var config: TlsClientConfig,
        var session_cache: Optional[SessionCache],
    ) raises TlsError:
        self._box = _alloc_connector_box(backend^, config^, session_cache^)

    def __init__(
        out self,
        *,
        box: MutPointer[_ConnectorBox, MutUnsafeUntrackedOrigin],
    ):
        self._box = box

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    @inline(.always)
    def __deinit__(deinit self):
        _release_connector_box(self._box)

    @inline(.always)
    def backend(self) -> OpenSsl3Backend:
        return self._box[].backend.copy()

    def with_shard_local_cache(self) raises TlsError -> Self:
        """Clones this connector with an isolated lock-free `SessionCacheMode.SHARD_LOCAL` cache.

        Reuses the already-built and prewarmed `ClientSslCtxGuard` (`SSL_CTX` +
        parsed CA `X509_STORE`) instead of re-parsing the system CA bundle per
        shard; per-session `ClientSslExData` routes `new_session_cb` into each
        shard's isolated `SessionCache`.
        """
        ref box = self._box.as_imm()[]
        var cfg = box.config.copy()
        cfg.session_cache.mode = SessionCacheMode.SHARD_LOCAL
        var sc: Optional[SessionCache] = None
        var can_reuse_ctx = False
        if case .some(ref existing) = box.session_cache:
            sc = Optional(existing.clone_isolated())
            can_reuse_ctx = True
        elif (
            cfg.session_cache.max_entries > 0
            and cfg.session_cache.ttl.as_ns() > 0
        ):
            sc = Optional(SessionCache(self.backend(), cfg.session_cache))
        else:
            can_reuse_ctx = True

        if can_reuse_ctx:
            var new_box = _alloc_connector_box_with_guard(
                self.backend(),
                cfg^,
                sc^,
                box.ctx_guard.copy(),
                box.alpn_csv,
                box.stats.copy(),
            )
            return Self(box=new_box)

        var rebuilt = _alloc_connector_box(
            self.backend(), cfg^, sc^, box.stats.copy()
        )
        return Self(box=rebuilt)

    @inline(.always)
    def cache_len(self) -> Int:
        if case .some(ref sc) = self._box.as_imm()[].session_cache:
            return sc.len()
        return 0

    @inline(.always)
    def clear_cache(self):
        if case .some(ref sc) = self._box.as_imm()[].session_cache:
            sc.clear()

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

    def connect[
        S: AsyncRead & AsyncWrite & Movable,
        I: Io,
    ](
        self,
        mut io: I,
        var stream: S,
        server_name: StringSpan,
        port: UInt16 = 443,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[S]:
        """Performs the client-side TLS handshake over `stream`.

        Closes/aborts `stream` before raising on any handshake failure, timeout,
        or `stop_token` cancellation so zero file descriptors leak. When
        `err_ctx` is provided, populates structured OpenSSL / X.509 diagnostics
        on the error path before aborting the session (zero allocation on the
        happy path).
        """
        ref box = self._box.as_imm()[]
        ref cfg = box.config
        var wall_secs = _tls_wall_now_secs(io)
        var now_ns = io.io_now_ns()

        var cache_key = String()
        if box.session_cache:
            var host_for_key = String(server_name)
            if case .some(ref ov) = cfg.sni_override:
                if ov.byte_length() > 0:
                    host_for_key = String(server_name, "|", ov)
            cache_key = make_session_cache_key(host_for_key, port, box.alpn_csv)

        var session: TlsSession
        try:
            session = TlsSession.new_client(
                self.backend(),
                box.ctx_guard.copy(),
                server_name,
                verify_mode=cfg.verify_mode,
                sni_override=cfg.sni_override,
                disable_sni=cfg.disable_sni,
                bio_buf_size=cfg.tls_config.bio_buf_size,
                ignore_unexpected_eof=cfg.tls_config.ignore_unexpected_eof,
                wait_for_peer_close_notify=cfg.tls_config.wait_for_peer_close_notify,
                alpn_required=cfg.tls_config.alpn_required,
                verify_time_secs=Optional(wall_secs),
                cache_key=cache_key^,
                now_ns=now_ns,
                session_cache=box.session_cache.copy(),
                stats=box.stats.copy(),
            )
        except err:
            if case .some(ref st) = box.stats:
                st.record_handshake_failure()
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.backend().error_context(err, "tls_connect")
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

    def connect[
        S: AsyncRead & AsyncWrite & Movable,
        I: Io,
    ](
        self,
        mut io: I,
        var stream: S,
        server_name: StringSpan,
        port: UInt16 = 443,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[S]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        return self.connect(
            io,
            stream^,
            server_name,
            port,
            timeout,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()),
        )

    def connect_addr[
        I: Io,
    ](
        self,
        mut io: I,
        addr: SockAddr,
        server_name: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        err_ctx: Optional[
            MutPointer[TlsErrorContext, MutUnsafeUntrackedOrigin]
        ] = None,
    ) raises TlsError -> TlsStream[TcpStream]:
        """Connects a `TcpStream` to `addr` and completes the client TLS handshake.

        Shares a single overall `timeout` deadline and cooperative `stop_token`
        across both TCP connect and the TLS handshake. When `err_ctx` is
        provided, captures cold-path error diagnostics before raising.
        """
        if stop_token.stop_requested():
            var stop_err = TlsError.from_io_error(IoError.STOPPED)
            if case .some(ref st) = self._box.as_imm()[].stats:
                st.record_handshake_failure()
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.backend().error_context(
                    stop_err, "tls_connect_addr"
                )
            raise stop_err
        var deadline_ns: Optional[UInt64] = None
        if case .some(dur) = timeout:
            var now = io.io_now_ns()
            var dl = now + dur.as_ns()
            if dl < now:
                dl = UInt64.max
            deadline_ns = Optional(dl)
        var tcp: TcpStream
        try:
            tcp = TcpStream.connect_with(io, addr, timeout, stop_token)
        except err:
            var mapped = TlsError.from_io_error(err)
            if case .some(ref st) = self._box.as_imm()[].stats:
                st.record_handshake_failure()
            if case .some(ctx_ptr) = err_ctx:
                ctx_ptr[] = self.backend().error_context(
                    mapped, "tls_connect_addr"
                )
            raise mapped
        var rem_timeout: Optional[Duration] = None
        if case .some(dl) = deadline_ns:
            var now = io.io_now_ns()
            if now >= dl:
                try:
                    tcp^.close(io)
                except:
                    pass
                var to_err = TlsError.from_io_error(IoError.TIMED_OUT)
                if case .some(ref st) = self._box.as_imm()[].stats:
                    st.record_handshake_failure()
                if case .some(ctx_ptr) = err_ctx:
                    ctx_ptr[] = self.backend().error_context(
                        to_err, "tls_connect_addr"
                    )
                raise to_err
            rem_timeout = Optional(Duration.from_ns(dl - now))
        return self.connect(
            io, tcp^, server_name, addr.port(), rem_timeout, stop_token, err_ctx
        )

    def connect_addr[
        I: Io,
    ](
        self,
        mut io: I,
        addr: SockAddr,
        server_name: StringSpan,
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
        *,
        err_ctx: MutPointer[TlsErrorContext, _],
    ) raises TlsError -> TlsStream[TcpStream]:
        """Ergonomic overload accepting a tracked `Pointer(to=ctx)` for `err_ctx`.
        """
        return self.connect_addr(
            io,
            addr,
            server_name,
            timeout,
            stop_token,
            Optional(err_ctx.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()),
        )
