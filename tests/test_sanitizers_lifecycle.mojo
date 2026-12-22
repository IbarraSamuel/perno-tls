"""ASan/LSan, TSan, and `alloc_spy` net-live-alloc lifecycle churn verification suite.

Exercises 120+ full lifecycle cycles (after warmup) with deterministic teardown:
  - `TlsAcceptor.reload()` `SSL_CTX` swaps & `rotate_ticket_keys_random()`
  - Bounded client `SessionCache` LRU+TTL evictions (`SSL_SESSION_free`)
  - `into_split()` + `reunite()` + half-close (`ClosingTlsReadHalf`/`ClosingTlsWriteHalf`)
  - `ClosingTlsStream.abort()` on explicitly poisoned streams
  - Multi-thread TSan stress (`TlsAcceptor` concurrent accept + reload + shared `TlsConnector` cache)
"""

from std.atomic import Atomic
from std.collections import Array, List
from std.memory import (
    ArcPointer,
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.testing import TestSuite, assert_equal, assert_true
from std.time import sleep

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopToken,
    TcpListener,
    TcpStream,
)
from perno.bytes import Bytes
from perno.spi import (
    AsyncRead,
    AsyncWrite,
    Io,
    Proactor,
    Runtime,
    ShardedTcpListener,
    read_exact,
)
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
    SniEntry,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsError,
    TlsListener,
    TlsProtocolPreset,
    TlsReloadHandle,
    TlsServerConfig,
    TlsStream,
    TlsVerifyMode,
)
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.spi import (
    ClientSslCtxGuard,
    ClientSslCtxOwner,
    ServerSnapshotController,
    TlsSession,
)
from tests.support.alloc_spy_guard import AllocSpy
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    WILDCARD_KEY_PEM,
    server_chain_pem,
    wildcard_chain_pem,
)
from tests.support.test_runtime import (
    LiveRuntimeApp,
    TestThread as Thread,
    run_live_runtime,
)


struct _PoisonMemState(Movable):
    var write_calls: Int

    def __init__(out self):
        self.write_calls = 0


struct _PoisonMemStream(AsyncRead, AsyncWrite, Movable):
    var state: ArcPointer[_PoisonMemState]

    def __init__(out self, state: ArcPointer[_PoisonMemState]):
        self.state = state.copy()

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        return 0

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        self.state[].write_calls += 1
        if self.state[].write_calls == 1:
            return 8 if len(data) > 8 else len(data)
        raise IoError.CONNRESET

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


def _run_poison_abort_cycle[
    I: Io
](
    mut io: I,
    backend: OpenSsl3Backend,
    mut s_ctrl: ServerSnapshotController,
    c_guard: ClientSslCtxGuard,
) raises:
    var t_now = VALID_NOT_BEFORE_SECS + 10_000
    var s_sess = TlsSession.new_server(
        backend, s_ctrl.acquire(), verify_time_secs=Optional(t_now)
    )
    var c_sess = TlsSession.new_client(
        backend,
        c_guard.copy(),
        "localhost",
        verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
        verify_time_secs=Optional(t_now),
    )
    for _ in range(32):
        var cs = c_sess.handshake_step()
        while c_sess.net_pending() > 0:
            var rv = c_sess.net_read_view()
            var wv = s_sess.net_write_view()
            var n = len(rv) if len(rv) <= len(wv) else len(wv)
            for i in range(n):
                wv[i] = rv[i]
            c_sess.net_read_commit(n)
            s_sess.net_write_commit(n)
        var ss = s_sess.handshake_step()
        while s_sess.net_pending() > 0:
            var rv2 = s_sess.net_read_view()
            var wv2 = c_sess.net_write_view()
            var n2 = len(rv2) if len(rv2) <= len(wv2) else len(wv2)
            for i in range(n2):
                wv2[i] = rv2[i]
            s_sess.net_read_commit(n2)
            c_sess.net_write_commit(n2)
        if cs.is_done() and ss.is_done():
            break

    var pstate = ArcPointer(_PoisonMemState())
    var tls = TlsStream[_PoisonMemStream](_PoisonMemStream(pstate), c_sess^)
    with tls^.closing(io) as g:
        var failed = False
        try:
            g.write_all(
                io,
                Bytes.from_static(
                    "payload-exceeding-eight-bytes-for-poison-abort"
                ).as_span(),
            )
        except:
            failed = True
        assert_true(failed)
        assert_true(g.is_poisoned())
    # __exit__ sees poisoned=True -> invokes abort() deterministically
    _ = s_sess^


struct _LifecycleBatchApp(LiveRuntimeApp):
    comptime Result = Bool
    var warmup_cycles: Int
    var total_cycles: Int
    var acceptor: TlsAcceptor
    var connector: TlsConnector
    var pair_a: CertKeyPair
    var pair_b: CertKeyPair
    var backend: OpenSsl3Backend
    var s_ctrl_ptr: MutPointer[ServerSnapshotController, MutUntrackedOrigin]
    var c_guard: ClientSslCtxGuard
    var spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin]
    var delta_ptr: MutPointer[Int64, MutUntrackedOrigin]

    def __init__(
        out self,
        warmup_cycles: Int,
        total_cycles: Int,
        var acceptor: TlsAcceptor,
        var connector: TlsConnector,
        var pair_a: CertKeyPair,
        var pair_b: CertKeyPair,
        var backend: OpenSsl3Backend,
        s_ctrl_ptr: MutPointer[ServerSnapshotController, MutUntrackedOrigin],
        var c_guard: ClientSslCtxGuard,
        spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
        delta_ptr: MutPointer[Int64, MutUntrackedOrigin],
    ):
        self.warmup_cycles = warmup_cycles
        self.total_cycles = total_cycles
        self.acceptor = acceptor^
        self.connector = connector^
        self.pair_a = pair_a^
        self.pair_b = pair_b^
        self.backend = backend^
        self.s_ctrl_ptr = s_ctrl_ptr
        self.c_guard = c_guard^
        self.spy_ptr = spy_ptr
        self.delta_ptr = delta_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var warmup_cycles = self.warmup_cycles
        var total_cycles = self.total_cycles
        var acceptor = self.acceptor.copy()
        var connector = self.connector.copy()
        var pair_a = self.pair_a.copy()
        var pair_b = self.pair_b.copy()
        var backend = self.backend.copy()
        var s_ctrl_ptr = self.s_ctrl_ptr
        var c_guard = self.c_guard.copy()
        var spy_ptr = self.spy_ptr
        var delta_ptr = self.delta_ptr

        def _entry(
            mut io: FiberIo[P],
        ) raises {
            imm warmup_cycles,
            imm total_cycles,
            imm acceptor,
            imm connector,
            imm pair_a,
            imm pair_b,
            imm backend,
            var s_ctrl_ptr,
            imm c_guard,
            var spy_ptr,
            var delta_ptr,
        } -> Bool:
            var listener = TlsListener.bind(
                io, SockAddr.loopback(0), acceptor.copy()
            )
            var addr = listener.local_addr()

            with listener^.closing(io) as l:
                var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                with io.scope() as grp:

                    def _srv(
                        mut io2: FiberIo[P],
                        var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                    ) raises {imm total_cycles}:
                        for i in range(total_cycles):
                            var st = lptr[].accept(io2)
                            var rh, wh = st^.into_split(io2)
                            var buf = Array[UInt8, 8](fill=UInt8(0))
                            read_exact(rh, io2, Span(buf)[0:4])
                            wh.write_all(io2, Span(buf)[0:4])
                            if i % 2 == 0:
                                var re = rh^.reunite(wh^)
                                re^.close(io2)
                            else:
                                rh^.close(io2)
                                wh^.close(io2)

                    grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                    for i in range(total_cycles):
                        if i == warmup_cycles and spy_ptr[].active:
                            spy_ptr[].reset()
                        # Rotate SSL_CTX + ticket keys every cycle to churn refcounted snapshots
                        if i % 2 == 0:
                            var entries = List[SniEntry]()
                            entries.append(
                                SniEntry("*.example.com", pair_b.copy())
                            )
                            acceptor.reload(
                                TlsServerConfig(
                                    pair_a.copy(),
                                    sni_entries=entries^,
                                    tls_config=TlsConfig(
                                        preset=TlsProtocolPreset.TLS_1_3_ONLY
                                    ),
                                )
                            )
                        else:
                            acceptor.rotate_ticket_keys_random()

                        # Use distinct cache keys via alternating SNI names to force LRU evictions (cap=4)
                        var host = "localhost" if (
                            i % 5 != 0
                        ) else "sub.example.com"
                        var cli = connector.connect_addr(io, addr, host)
                        var cr, cw = cli^.into_split(io)
                        cw.write_all(io, Bytes.from_static("life").as_span())
                        var rbuf = Array[UInt8, 8](fill=UInt8(0))
                        read_exact(cr, io, Span(rbuf)[0:4])
                        assert_equal(
                            String(unsafe_from_utf8=Span(rbuf)[0:4]), "life"
                        )
                        if i % 2 == 0:
                            var re = cr^.reunite(cw^)
                            re^.close(io)
                        else:
                            cr^.close(io)
                            cw^.close(io)

                        # Poisoned stream + abort() every cycle
                        _run_poison_abort_cycle(
                            io, backend, s_ctrl_ptr[], c_guard
                        )

            if spy_ptr[].active:
                delta_ptr[] = spy_ptr[].live_delta()
            return True

        return rt.run_fiber(_entry)


def _run_lifecycle_batch(
    warmup_cycles: Int,
    cycles: Int,
    backend: OpenSsl3Backend,
    pair_a: CertKeyPair,
    pair_b: CertKeyPair,
    roots: RootCertStore,
    mut spy: AllocSpy,
) raises -> Int64:
    var cfg_a = TlsServerConfig(
        pair_a.copy(),
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    var acceptor = TlsAcceptor(cfg_a^)

    var connector = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots.copy()),
            session_cache=SessionCacheConfig(
                max_entries=4,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )

    var s_ctrl = ServerSnapshotController(
        backend.copy(), TlsServerConfig(pair_a.copy())
    )
    var s_ctrl_ptr = Pointer(to=s_ctrl).unsafe_origin_cast[MutUntrackedOrigin]()
    var c_owner = ClientSslCtxOwner.build(
        backend,
        TlsClientConfig(verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY),
    )
    var c_guard = ClientSslCtxGuard(c_owner^)

    var total_cycles = warmup_cycles + cycles
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUntrackedOrigin]()

    var measured_delta: Int64 = 0
    var delta_ptr = Pointer(to=measured_delta).unsafe_origin_cast[
        MutUntrackedOrigin
    ]()
    var app = _LifecycleBatchApp(
        warmup_cycles,
        total_cycles,
        acceptor^,
        connector.copy(),
        pair_a.copy(),
        pair_b.copy(),
        backend.copy(),
        s_ctrl_ptr,
        c_guard^,
        spy_ptr,
        delta_ptr,
    )
    assert_true(run_live_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = delta_ptr
    _ = spy_ptr
    _ = s_ctrl_ptr
    _ = s_ctrl^
    connector.clear_cache()
    return measured_delta


def test_lifecycle_120_cycles_zero_leaks() raises:
    var spy = AllocSpy()
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        wildcard_chain_pem().as_bytes(),
        WILDCARD_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    # Compare 120 vs 240 measured full lifecycle cycles: net-live delta must
    # stay O(1)-bounded and show zero per-cycle growth (d240 <= d120).
    var d120 = _run_lifecycle_batch(8, 120, backend, pair_a, pair_b, roots, spy)
    var d240 = _run_lifecycle_batch(8, 240, backend, pair_a, pair_b, roots, spy)
    if spy.active:
        assert_true(
            d120 >= Int64(0) and d120 <= Int64(4) and d240 <= d120,
            String(
                t"expected O(1) zero-leak net-live delta across 120/240 cycles,"
                t" got d120={d120}, d240={d240}"
            ),
        )

    _ = roots^
    _ = pair_b^
    _ = pair_a^
    _ = backend^
    _ = spy


# ===-----------------------------------------------------------------------===#
# Multi-Thread TSan Stress: Concurrent Accept + Reload + Shared SessionCache
# ===-----------------------------------------------------------------------===#


struct _TsanServerArgs:
    var acceptor: TlsAcceptor
    var port: Atomic[Int32]
    var stop_flag: Atomic[UInt8]
    var accepted: Atomic[UInt64]

    def __init__(out self, var acceptor: TlsAcceptor):
        self.acceptor = acceptor^
        self.port = Atomic[Int32](Int32(0))
        self.stop_flag = Atomic[UInt8](UInt8(0))
        self.accepted = Atomic[UInt64](UInt64(0))


struct _TsanServerApp(LiveRuntimeApp):
    comptime Result = Bool
    var ctx: MutPointer[_TsanServerArgs, MutUntrackedOrigin]

    def __init__(
        out self, ctx: MutPointer[_TsanServerArgs, MutUntrackedOrigin]
    ):
        self.ctx = ctx

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var ctx = self.ctx

        def _entry(mut io: FiberIo[P]) raises {var ctx} -> Bool:
            var listener = TlsListener.bind(
                io, SockAddr.loopback(0), ctx[].acceptor.copy()
            )
            var p = Int32(listener.local_addr().port())
            ctx[].port.store[ordering=.release](p)

            with listener^.closing(io) as l:
                while ctx[].stop_flag.load[ordering=.acquire]() == UInt8(0):
                    try:
                        var inc, _ = l[].accept_incoming(io)
                        with inc^.handshake_closing(
                            io, timeout=Optional(Duration.secs(2))
                        ) as s:
                            var buf = Array[UInt8, 8](fill=UInt8(0))
                            var n = s.read(io, Span(buf))
                            if n > 0:
                                s.write_all(io, Span(buf)[0:n])
                            _ = ctx[].accepted.fetch_add[ordering=.relaxed](
                                UInt64(1)
                            )
                    except:
                        pass
            return True

        return rt.run_fiber(_entry)


def _tsan_server_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_TsanServerArgs]()
    try:
        var app = _TsanServerApp(ctx)
        _ = run_live_runtime(app, RuntimeConfig(num_p_shards=1))
    except:
        pass
    return arg


struct _TsanClientArgs:
    var connector: TlsConnector
    var port: UInt16
    var iters: Int
    var ok_count: Atomic[UInt64]

    def __init__(
        out self, var connector: TlsConnector, port: UInt16, iters: Int
    ):
        self.connector = connector^
        self.port = port
        self.iters = iters
        self.ok_count = Atomic[UInt64](UInt64(0))


struct _TsanClientApp(LiveRuntimeApp):
    comptime Result = Bool
    var ctx: MutPointer[_TsanClientArgs, MutUntrackedOrigin]

    def __init__(
        out self, ctx: MutPointer[_TsanClientArgs, MutUntrackedOrigin]
    ):
        self.ctx = ctx

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var ctx = self.ctx

        def _entry(mut io: FiberIo[P]) raises {var ctx} -> Bool:
            var addr = SockAddr.loopback(ctx[].port)
            for _ in range(ctx[].iters):
                var st = ctx[].connector.connect_addr(io, addr, "localhost")
                with st^.closing(io) as s:
                    s.write_all(io, Bytes.from_static("tsan").as_span())
                    var rbuf = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s[], io, Span(rbuf)[0:4])
                    if String(unsafe_from_utf8=Span(rbuf)[0:4]) == "tsan":
                        _ = ctx[].ok_count.fetch_add[ordering=.relaxed](
                            UInt64(1)
                        )
            return True

        return rt.run_fiber(_entry)


def _tsan_client_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_TsanClientArgs]()
    try:
        var app = _TsanClientApp(ctx)
        _ = run_live_runtime(app, RuntimeConfig(num_p_shards=1))
    except:
        pass
    return arg


struct _TsanReloadArgs:
    var acceptor: TlsAcceptor
    var pair_a: CertKeyPair
    var pair_b: CertKeyPair
    var stop_flag: Atomic[UInt8]
    var reloads: Atomic[UInt64]

    def __init__(
        out self,
        var acceptor: TlsAcceptor,
        var pair_a: CertKeyPair,
        var pair_b: CertKeyPair,
    ):
        self.acceptor = acceptor^
        self.pair_a = pair_a^
        self.pair_b = pair_b^
        self.stop_flag = Atomic[UInt8](UInt8(0))
        self.reloads = Atomic[UInt64](UInt64(0))


def _tsan_reload_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_TsanReloadArgs]()
    var i = 0
    while ctx[].stop_flag.load[ordering=.acquire]() == UInt8(0):
        try:
            if i % 2 == 0:
                var entries = List[SniEntry]()
                entries.append(SniEntry("api.perno.test", ctx[].pair_b.copy()))
                ctx[].acceptor.reload(
                    TlsServerConfig(
                        ctx[].pair_a.copy(),
                        sni_entries=entries^,
                        tls_config=TlsConfig(
                            preset=TlsProtocolPreset.TLS_1_3_ONLY
                        ),
                    )
                )
            else:
                ctx[].acceptor.rotate_ticket_keys_random()
            _ = ctx[].reloads.fetch_add[ordering=.relaxed](UInt64(1))
        except:
            pass
        i += 1
        sleep(0.002)
    return arg


struct _TsanWakeApp(LiveRuntimeApp):
    comptime Result = Bool
    var bound_port: Int32
    var connector: TlsConnector

    def __init__(
        out self,
        bound_port: Int32,
        var connector: TlsConnector,
    ):
        self.bound_port = bound_port
        self.connector = connector^

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var bound_port = self.bound_port
        var connector = self.connector.copy()

        def _wake(
            mut io: FiberIo[P],
        ) raises {imm bound_port, imm connector} -> Bool:
            var st = connector.connect_addr(
                io, SockAddr.loopback(UInt16(bound_port)), "localhost"
            )
            with st^.closing(io) as s:
                s.write_all(io, Bytes.from_static("bye!").as_span())
                var b = Array[UInt8, 8](fill=UInt8(0))
                read_exact(s[], io, Span(b)[0:4])
            return True

        return rt.run_fiber(_wake)


def test_multithread_tsan_acceptor_reload_and_shared_connector() raises:
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var acceptor = TlsAcceptor(
        TlsServerConfig(
            pair_a.copy(),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )
    var connector = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=SessionCacheConfig(
                max_entries=16,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )

    var srv_args = _TsanServerArgs(acceptor.copy())
    var srv_thr = Thread.spawn(
        _tsan_server_worker,
        Pointer(to=srv_args)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    var bound_port: Int32 = 0
    for _ in range(200):
        bound_port = srv_args.port.load[ordering=.acquire]()
        if bound_port > 0:
            break
        sleep(0.01)
    assert_true(bound_port > 0)

    var rel_args = _TsanReloadArgs(
        acceptor.copy(), pair_a.copy(), pair_b.copy()
    )
    var rel_thr = Thread.spawn(
        _tsan_reload_worker,
        Pointer(to=rel_args)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    var cli_args = List[_TsanClientArgs](capacity=4)
    for _ in range(4):
        cli_args.append(
            _TsanClientArgs(connector.copy(), UInt16(bound_port), 8)
        )
    var cli_thrs = List[Thread](capacity=4)
    for i in range(4):
        cli_thrs.append(
            Thread.spawn(
                _tsan_client_worker,
                Pointer(to=cli_args[i])
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
        )

    var total_ok: UInt64 = 0
    for i in range(4):
        assert_equal(cli_thrs[i].join(), Int32(0))
        total_ok += cli_args[i].ok_count.load[ordering=.acquire]()

    rel_args.stop_flag.store[ordering=.release](UInt8(1))
    assert_equal(rel_thr.join(), Int32(0))

    srv_args.stop_flag.store[ordering=.release](UInt8(1))
    # Wake server accept() with one final connection
    try:
        var wake_app = _TsanWakeApp(
            bound_port,
            connector.copy(),
        )
        _ = run_live_runtime(wake_app, RuntimeConfig(num_p_shards=1))
    except:
        pass
    assert_equal(srv_thr.join(), Int32(0))

    assert_equal(total_ok, UInt64(32))
    var total_ops = rel_args.reloads.load[ordering=.acquire]()
    assert_true(total_ops >= UInt64(1))
    assert_equal(
        acceptor.reload_count() + acceptor.ticket_rotation_count(), total_ops
    )
    connector.clear_cache()


def test_multithread_tsan_multi_server_shards_tickets() raises:
    """TSan regression: >=2 concurrent server shards sharing one `TlsAcceptor` with `enable_tickets=True`.

    Previously triggered a TSan data race in `_ticket_key_evp_cb` / `handle_ticket_key_evp_cb`
    when multiple server threads concurrently encrypted/decrypted TLS 1.3 session tickets.
    """
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var srv_cfg = TlsServerConfig(
        pair_a.copy(),
        enable_tickets=True,
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    var acceptor = TlsAcceptor(srv_cfg^, backend=Optional(backend.copy()))
    var connector = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=SessionCacheConfig(
                max_entries=32,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )

    # Spawn 2 independent server shards sharing the SAME copied TlsAcceptor (and TicketKeySnapshot!)
    var srv1 = _TsanServerArgs(acceptor.copy())
    var srv2 = _TsanServerArgs(acceptor.copy())
    var t_srv1 = Thread.spawn(
        _tsan_server_worker,
        Pointer(to=srv1)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )
    var t_srv2 = Thread.spawn(
        _tsan_server_worker,
        Pointer(to=srv2)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    var p1: Int32 = 0
    var p2: Int32 = 0
    for _ in range(200):
        p1 = srv1.port.load[ordering=.acquire]()
        p2 = srv2.port.load[ordering=.acquire]()
        if p1 > 0 and p2 > 0:
            break
        sleep(0.01)
    assert_true(p1 > 0 and p2 > 0)

    var rel_args = _TsanReloadArgs(
        acceptor.copy(), pair_a.copy(), pair_b.copy()
    )
    var rel_thr = Thread.spawn(
        _tsan_reload_worker,
        Pointer(to=rel_args)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    var cli1 = _TsanClientArgs(connector.copy(), UInt16(p1), 12)
    var cli2 = _TsanClientArgs(connector.copy(), UInt16(p2), 12)
    var cli3 = _TsanClientArgs(connector.copy(), UInt16(p1), 12)
    var cli4 = _TsanClientArgs(connector.copy(), UInt16(p2), 12)
    var t_cli1 = Thread.spawn(
        _tsan_client_worker,
        Pointer(to=cli1)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )
    var t_cli2 = Thread.spawn(
        _tsan_client_worker,
        Pointer(to=cli2)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )
    var t_cli3 = Thread.spawn(
        _tsan_client_worker,
        Pointer(to=cli3)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )
    var t_cli4 = Thread.spawn(
        _tsan_client_worker,
        Pointer(to=cli4)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    assert_equal(t_cli1.join(), Int32(0))
    assert_equal(t_cli2.join(), Int32(0))
    assert_equal(t_cli3.join(), Int32(0))
    assert_equal(t_cli4.join(), Int32(0))

    var total_ok = (
        cli1.ok_count.load[ordering=.acquire]()
        + cli2.ok_count.load[ordering=.acquire]()
        + cli3.ok_count.load[ordering=.acquire]()
        + cli4.ok_count.load[ordering=.acquire]()
    )

    rel_args.stop_flag.store[ordering=.release](UInt8(1))
    assert_equal(rel_thr.join(), Int32(0))

    srv1.stop_flag.store[ordering=.release](UInt8(1))
    srv2.stop_flag.store[ordering=.release](UInt8(1))
    try:
        var w1 = _TsanWakeApp(p1, connector.copy())
        _ = run_live_runtime(w1, RuntimeConfig(num_p_shards=1))
    except:
        pass
    try:
        var w2 = _TsanWakeApp(p2, connector.copy())
        _ = run_live_runtime(w2, RuntimeConfig(num_p_shards=1))
    except:
        pass

    assert_equal(t_srv1.join(), Int32(0))
    assert_equal(t_srv2.join(), Int32(0))

    assert_equal(total_ok, UInt64(48))
    assert_true(srv1.accepted.load[ordering=.acquire]() >= UInt64(24))
    assert_true(srv2.accepted.load[ordering=.acquire]() >= UInt64(24))
    var total_ops = rel_args.reloads.load[ordering=.acquire]()
    assert_true(total_ops >= UInt64(1))
    assert_equal(
        acceptor.reload_count() + acceptor.ticket_rotation_count(), total_ops
    )
    assert_equal(srv1.acceptor.reload_count(), acceptor.reload_count())
    assert_equal(
        srv2.acceptor.ticket_rotation_count(), acceptor.ticket_rotation_count()
    )
    connector.clear_cache()
    _ = cli1^
    _ = cli2^
    _ = cli3^
    _ = cli4^
    _ = rel_args^
    _ = srv1^
    _ = srv2^
    _ = acceptor^
    _ = connector^
    _ = pair_a^
    _ = pair_b^
    _ = backend^


struct _ShardedTsanClientArgs:
    var connector: TlsConnector
    var port: UInt16
    var iters: Int
    var ok_count: Atomic[UInt64]
    var resumed_count: Atomic[UInt64]

    def __init__(
        out self, var connector: TlsConnector, port: UInt16, iters: Int
    ):
        self.connector = connector^
        self.port = port
        self.iters = iters
        self.ok_count = Atomic[UInt64](UInt64(0))
        self.resumed_count = Atomic[UInt64](UInt64(0))


struct _ShardedTsanClientApp(LiveRuntimeApp):
    comptime Result = Bool
    var ctx: MutPointer[_ShardedTsanClientArgs, MutUntrackedOrigin]

    def __init__(
        out self, ctx: MutPointer[_ShardedTsanClientArgs, MutUntrackedOrigin]
    ):
        self.ctx = ctx

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var ctx = self.ctx

        def _entry(mut io: FiberIo[P]) raises {var ctx} -> Bool:
            var addr = SockAddr.loopback(ctx[].port)
            for _ in range(ctx[].iters):
                var st = ctx[].connector.connect_addr(io, addr, "localhost")
                with st^.closing(io) as s:
                    if s.is_resumed():
                        _ = ctx[].resumed_count.fetch_add[ordering=.relaxed](
                            UInt64(1)
                        )
                    s.write_all(io, Bytes.from_static("shrd").as_span())
                    var rbuf = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s[], io, Span(rbuf)[0:4])
                    if String(unsafe_from_utf8=Span(rbuf)[0:4]) == "shrd":
                        _ = ctx[].ok_count.fetch_add[ordering=.relaxed](
                            UInt64(1)
                        )
            return True

        return rt.run_fiber(_entry)


def _sharded_tsan_client_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_ShardedTsanClientArgs]()
    try:
        var app = _ShardedTsanClientApp(ctx)
        _ = run_live_runtime(app, RuntimeConfig(num_p_shards=1))
    except:
        pass
    return arg


struct _ShardedRuntimeDriver[P: Proactor]:
    var rt_ptr: MutPointer[Runtime[Self.P], MutUntrackedOrigin]
    var ready_ptr: MutPointer[Atomic[UInt8], MutUntrackedOrigin]
    var addr_ptr: MutPointer[SockAddr, MutUntrackedOrigin]
    var acceptor: TlsAcceptor
    var connector: TlsConnector
    var pair_a: CertKeyPair
    var pair_b: CertKeyPair
    var total_ok: Atomic[UInt64]
    var total_resumed: Atomic[UInt64]
    var total_ops: Atomic[UInt64]

    def __init__(
        out self,
        rt_ptr: MutPointer[Runtime[Self.P], MutUntrackedOrigin],
        ready_ptr: MutPointer[Atomic[UInt8], MutUntrackedOrigin],
        addr_ptr: MutPointer[SockAddr, MutUntrackedOrigin],
        var acceptor: TlsAcceptor,
        var connector: TlsConnector,
        var pair_a: CertKeyPair,
        var pair_b: CertKeyPair,
    ):
        self.rt_ptr = rt_ptr
        self.ready_ptr = ready_ptr
        self.addr_ptr = addr_ptr
        self.acceptor = acceptor^
        self.connector = connector^
        self.pair_a = pair_a^
        self.pair_b = pair_b^
        self.total_ok = Atomic[UInt64](UInt64(0))
        self.total_resumed = Atomic[UInt64](UInt64(0))
        self.total_ops = Atomic[UInt64](UInt64(0))


def _sharded_driver_worker[
    P: Proactor
](
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[
    MutUntrackedOrigin
]:
    var d = arg.unsafe_bitcast[_ShardedRuntimeDriver[P]]()
    for _ in range(400):
        if d[].ready_ptr[].load[ordering=.acquire]() != UInt8(0):
            break
        sleep(0.005)
    var port = d[].addr_ptr[].port()
    if port > 0:
        try:
            var rel_args = _TsanReloadArgs(
                d[].acceptor.copy(), d[].pair_a.copy(), d[].pair_b.copy()
            )
            var rel_thr = Thread.spawn(
                _tsan_reload_worker,
                Pointer(to=rel_args)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )

            var c1 = _ShardedTsanClientArgs(d[].connector.copy(), port, 12)
            var c2 = _ShardedTsanClientArgs(d[].connector.copy(), port, 12)
            var c3 = _ShardedTsanClientArgs(d[].connector.copy(), port, 12)
            var t1 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
            var t3 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c3)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            _ = t3.join()

            rel_args.stop_flag.store[ordering=.release](UInt8(1))
            _ = rel_thr.join()

            d[].total_ok.store[ordering=.release](
                c1.ok_count.load[ordering=.acquire]()
                + c2.ok_count.load[ordering=.acquire]()
                + c3.ok_count.load[ordering=.acquire]()
            )
            d[].total_resumed.store[ordering=.release](
                c1.resumed_count.load[ordering=.acquire]()
                + c2.resumed_count.load[ordering=.acquire]()
                + c3.resumed_count.load[ordering=.acquire]()
            )
            d[].total_ops.store[ordering=.release](
                rel_args.reloads.load[ordering=.acquire]()
            )
            d[].connector.clear_cache()
        except:
            pass

    d[].rt_ptr[].request_stop()
    return arg


struct _ShardedRuntimeTsanApp(LiveRuntimeApp):
    comptime Result = Bool
    var acceptor: TlsAcceptor
    var connector: TlsConnector
    var pair_a: CertKeyPair
    var pair_b: CertKeyPair

    def __init__(
        out self,
        var acceptor: TlsAcceptor,
        var connector: TlsConnector,
        var pair_a: CertKeyPair,
        var pair_b: CertKeyPair,
    ):
        self.acceptor = acceptor^
        self.connector = connector^
        self.pair_a = pair_a^
        self.pair_b = pair_b^

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](UInt8(0))
        var accepted = Atomic[UInt64](UInt64(0))
        var acc_ptr = Pointer(to=self.acceptor).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()
        var cnt_ptr = Pointer(to=accepted).unsafe_origin_cast[
            MutUntrackedOrigin
        ]()

        var drv = _ShardedRuntimeDriver[P](
            Pointer(to=rt).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=ready).unsafe_origin_cast[MutUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[MutUntrackedOrigin](),
            self.acceptor.copy(),
            self.connector.copy(),
            self.pair_a.copy(),
            self.pair_b.copy(),
        )
        var dthr = Thread.spawn(
            _sharded_driver_worker[P],
            Pointer(to=drv)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
        )

        def _handle(
            mut io: FiberIo[P],
            var tcp: TcpStream,
            peer: SockAddr,
            shard_idx: Int,
            tok: StopToken,
        ) raises {var acc_ptr, var cnt_ptr}:
            _ = peer
            _ = shard_idx
            var s = acc_ptr[].accept(
                io, tcp^, timeout=Optional(Duration.secs(2)), stop_token=tok
            )
            with s^.closing(io) as g:
                var buf = Array[UInt8, 8](fill=UInt8(0))
                var n = g.read(io, Span(buf))
                if n > 0:
                    g.write_all(io, Span(buf)[0:n])
                _ = cnt_ptr[].fetch_add[ordering=.relaxed](UInt64(1))

        rt.serve_all_shards(
            SockAddr.loopback(0),
            _handle,
            usable_stack_bytes=262144,
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[MutUntrackedOrigin]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUntrackedOrigin]()
            ),
        )
        assert_equal(dthr.join(), Int32(0))
        assert_equal(ready.load[ordering=.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)
        assert_equal(drv.total_ok.load[ordering=.acquire](), UInt64(36))
        assert_true(accepted.load[ordering=.acquire]() >= UInt64(36))
        assert_true(drv.total_resumed.load[ordering=.acquire]() >= UInt64(1))
        var ops = drv.total_ops.load[ordering=.acquire]()
        assert_true(ops >= UInt64(1))
        assert_equal(
            self.acceptor.reload_count()
            + self.acceptor.ticket_rotation_count(),
            ops,
        )
        return True


def test_multithread_tsan_sharded_runtime_tickets() raises:
    """P1-23a TSan regression: single `Runtime(num_p_shards=2)` + `serve_all_shards`
    sharing one `TlsAcceptor(enable_tickets=True)` with concurrent ticket resumption,
    `reload()`, and `rotate_ticket_keys_random()`.
    """
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var acceptor = TlsAcceptor(
        TlsServerConfig(
            pair_a.copy(),
            enable_tickets=True,
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )
    var connector = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=SessionCacheConfig(
                max_entries=32,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        backend=Optional(backend.copy()),
    )

    var app = _ShardedRuntimeTsanApp(acceptor^, connector^, pair_a^, pair_b^)
    assert_true(
        run_live_runtime(
            app, RuntimeConfig(num_p_shards=2, enable_heartbeat=False)
        )
    )
    _ = app^
    _ = backend^


def _sharded_listener_driver_worker[
    P: Proactor
](
    arg: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[
    MutUnsafeUntrackedOrigin
]:
    var d = arg.unsafe_bitcast[_ShardedRuntimeDriver[P]]()
    for _ in range(400):
        if d[].ready_ptr[].load[ordering=.acquire]() != UInt8(0):
            break
        sleep(0.005)
    var port = d[].addr_ptr[].port()
    if port > 0:
        try:
            var rel_args = _TsanReloadArgs(
                d[].acceptor.copy(), d[].pair_a.copy(), d[].pair_b.copy()
            )
            var rel_thr = Thread.spawn(
                _tsan_reload_worker,
                Pointer(to=rel_args)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )

            # Each client thread gets its own isolated SHARD_LOCAL cache sharing the same prewarmed SSL_CTX
            var c1 = _ShardedTsanClientArgs(
                d[].connector.with_shard_local_cache(), port, 12
            )
            var c2 = _ShardedTsanClientArgs(
                d[].connector.with_shard_local_cache(), port, 12
            )
            var c3 = _ShardedTsanClientArgs(
                d[].connector.with_shard_local_cache(), port, 12
            )
            var t1 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c1)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t2 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c2)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            var t3 = Thread.spawn(
                _sharded_tsan_client_worker,
                Pointer(to=c3)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            )
            _ = t1.join()
            _ = t2.join()
            _ = t3.join()

            rel_args.stop_flag.store[ordering=.release](UInt8(1))
            _ = rel_thr.join()

            d[].total_ok.store[ordering=.release](
                c1.ok_count.load[ordering=.acquire]()
                + c2.ok_count.load[ordering=.acquire]()
                + c3.ok_count.load[ordering=.acquire]()
            )
            d[].total_resumed.store[ordering=.release](
                c1.resumed_count.load[ordering=.acquire]()
                + c2.resumed_count.load[ordering=.acquire]()
                + c3.resumed_count.load[ordering=.acquire]()
            )
            d[].total_ops.store[ordering=.release](
                rel_args.reloads.load[ordering=.acquire]()
            )
            c1.connector.clear_cache()
            c2.connector.clear_cache()
            c3.connector.clear_cache()
        except:
            pass

    d[].rt_ptr[].request_stop()
    return arg


struct _ShardedListenerTsanApp(LiveRuntimeApp):
    comptime Result = Bool
    var acceptor: TlsAcceptor
    var connector: TlsConnector
    var pair_a: CertKeyPair
    var pair_b: CertKeyPair

    def __init__(
        out self,
        var acceptor: TlsAcceptor,
        var connector: TlsConnector,
        var pair_a: CertKeyPair,
        var pair_b: CertKeyPair,
    ):
        self.acceptor = acceptor^
        self.connector = connector^
        self.pair_a = pair_a^
        self.pair_b = pair_b^

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        rt.start()
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](UInt8(0))
        var accepted = Atomic[UInt64](UInt64(0))
        var listener = ShardedTcpListener.create(
            rt,
            SockAddr.loopback(0),
            on_bound=Optional(
                Pointer(to=bound_addr).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
            ),
            ready_flag=Optional(
                Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
        var l_ptr = Pointer(to=listener).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var acc_ptr = Pointer(to=self.acceptor).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var cnt_ptr = Pointer(to=accepted).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

        var drv = _ShardedRuntimeDriver[P](
            Pointer(to=rt).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            self.acceptor.copy(),
            self.connector.copy(),
            self.pair_a.copy(),
            self.pair_b.copy(),
        )
        var dthr = Thread.spawn(
            _sharded_listener_driver_worker[P],
            Pointer(to=drv)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )

        def _shard_worker(
            mut io: FiberIo[P],
            shard_idx: Int,
            tok: StopToken,
        ) raises {var l_ptr, var acc_ptr, var cnt_ptr}:
            var shard_acc = l_ptr[].open_shard(io, shard_idx, tok)
            with shard_acc^.closing(io) as sa:
                with io.scope() as grp:
                    while not tok.stop_requested():
                        var tcp: TcpStream
                        var peer: SockAddr
                        try:
                            tcp, peer = sa.accept(io, tok)
                        except err:
                            if err == IoError.STOPPED or tok.stop_requested():
                                break
                            continue
                        _ = peer

                        def _conn(
                            mut sio: FiberIo[P],
                            var stream: TcpStream,
                        ) {var acc_ptr, var cnt_ptr, imm tok}:
                            try:
                                var s = acc_ptr[].accept(
                                    sio,
                                    stream^,
                                    timeout=Optional(Duration.secs(2)),
                                    stop_token=tok,
                                )
                                with s^.closing(sio) as g:
                                    var buf = Array[UInt8, 8](fill=UInt8(0))
                                    var n = g.read(sio, Span(buf))
                                    if n > 0:
                                        g.write_all(sio, Span(buf)[0:n])
                                    _ = cnt_ptr[].fetch_add[ordering=.relaxed](
                                        UInt64(1)
                                    )
                            except:
                                pass

                        grp[].spawn(io, tcp^, _conn, usable_stack_bytes=262144)

        rt.run_on_all_shards(_shard_worker, usable_stack_bytes=262144)
        assert_equal(dthr.join(), Int32(0))
        assert_true(listener.total_accepted() >= UInt64(36))
        _ = listener^
        assert_equal(ready.load[ordering=.acquire](), UInt8(1))
        assert_true(bound_addr.port() > 0)
        assert_equal(drv.total_ok.load[ordering=.acquire](), UInt64(36))
        assert_true(accepted.load[ordering=.acquire]() >= UInt64(36))
        var handle = self.acceptor.reload_handle()
        var ops = drv.total_ops.load[ordering=.acquire]()
        assert_true(ops >= UInt64(1))
        assert_equal(handle.total_reloads(), ops)
        assert_true(handle.ticket_ring_total_keys() >= 1)
        var srv_stats = handle.stats()
        var cli_stats = self.connector.stats()
        assert_true(srv_stats.handshakes_completed >= UInt64(36))
        assert_equal(srv_stats.active_sessions, UInt64(0))
        assert_true(cli_stats.handshakes_completed >= UInt64(36))
        assert_equal(cli_stats.active_sessions, UInt64(0))
        return True


def test_multithread_tsan_sharded_tcp_listener_reload_and_stats() raises:
    """P2-20b TSan test: explicit `ShardedTcpListener` + multi-shard `Runtime(num_p_shards=2)`
    with concurrent `TlsAcceptor.reload()`, `TlsReloadHandle`, `with_shard_local_cache()`,
    and `enable_stats=True`.
    """
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var acceptor = TlsAcceptor(
        TlsServerConfig(
            pair_a.copy(),
            enable_tickets=True,
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY, enable_stats=True
            ),
        ),
        backend=Optional(backend.copy()),
    )
    var connector = TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=SessionCacheConfig(
                max_entries=32,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY, enable_stats=True
            ),
        ),
        backend=Optional(backend.copy()),
    )

    var app = _ShardedListenerTsanApp(acceptor^, connector^, pair_a^, pair_b^)
    assert_true(
        run_live_runtime(
            app, RuntimeConfig(num_p_shards=2, enable_heartbeat=False)
        )
    )
    _ = app^
    _ = backend^


def test_init_in_place_lifecycle_churn() raises:
    """P3-2 ASan/LSan/TSan lifecycle churn for `ServerSnapshotController.init_in_place`,
    `ClientSslCtxOwner.init_in_place`, and `ClientSslCtxGuard.build` (success & error paths).
    """
    var backend = OpenSsl3Backend()
    var pair_a = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var pair_b = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var roots = RootCertStore.empty(Optional(backend.copy()))
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

    for i in range(40):
        # ServerSnapshotController.init_in_place error + success + reload + teardown
        var s_alloc = alloc(Layout[ServerSnapshotController].single())
        var s_ptr = s_alloc.unsafe_ptr()
        var s_init = False
        try:
            if i % 4 == 0:
                var failed = False
                try:
                    ServerSnapshotController.init_in_place(
                        s_ptr,
                        backend.copy(),
                        TlsServerConfig(
                            pair_a.copy(),
                            tls_config=TlsConfig(bio_buf_size=512),
                        ),
                    )
                except err:
                    assert_equal(err, TlsError.INVALID_CONFIG)
                    failed = True
                assert_true(failed)
            ServerSnapshotController.init_in_place(
                s_ptr,
                backend.copy(),
                TlsServerConfig(
                    pair_a.copy(),
                    enable_tickets=True,
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                ),
            )
            s_init = True
            var snap = s_ptr[].acquire()
            if i % 2 == 0:
                s_ptr[].reload(
                    TlsServerConfig(
                        pair_b.copy(),
                        enable_tickets=True,
                        tls_config=TlsConfig(
                            preset=TlsProtocolPreset.TLS_1_3_ONLY
                        ),
                    )
                )
                assert_equal(s_ptr[].reload_count(), UInt64(1))
            _ = snap^
        finally:
            if s_init:
                s_ptr.unsafe_deinit_pointee()
            dealloc(s_alloc^)

        # ClientSslCtxOwner.init_in_place error + success + teardown
        var c_alloc = alloc(Layout[ClientSslCtxOwner].single())
        var c_ptr = c_alloc.unsafe_ptr()
        var c_init = False
        try:
            if i % 4 == 0:
                var c_failed = False
                try:
                    var empty_rs = RootCertStore.empty(Optional(backend.copy()))
                    ClientSslCtxOwner.init_in_place(
                        c_ptr,
                        backend,
                        TlsClientConfig(root_store=Optional(empty_rs^)),
                    )
                except err:
                    assert_equal(err, TlsError.TRUST_STORE_EMPTY)
                    c_failed = True
                assert_true(c_failed)
            ClientSslCtxOwner.init_in_place(
                c_ptr,
                backend,
                TlsClientConfig(
                    root_store=Optional(roots.copy()),
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                ),
            )
            c_init = True
        finally:
            if c_init:
                c_ptr.unsafe_deinit_pointee()
            dealloc(c_alloc^)

        # ClientSslCtxGuard.build error + success
        if i % 4 == 0:
            var g_failed = False
            try:
                var empty_rs2 = RootCertStore.empty(Optional(backend.copy()))
                _ = ClientSslCtxGuard.build(
                    backend,
                    TlsClientConfig(root_store=Optional(empty_rs2^)),
                )
            except err:
                assert_equal(err, TlsError.TRUST_STORE_EMPTY)
                g_failed = True
            assert_true(g_failed)
        var cg = ClientSslCtxGuard.build(
            backend,
            TlsClientConfig(
                root_store=Optional(roots.copy()),
                tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
            ),
        )
        var cg_copy = cg.copy()
        _ = cg_copy^
        _ = cg^

    _ = roots^
    _ = pair_b^
    _ = pair_a^
    _ = backend^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
