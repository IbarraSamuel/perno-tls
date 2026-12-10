from std.collections import List
from std.memory import ArcPointer, MutPointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import AsyncRead, AsyncWrite, read_exact
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io
from perno.proactor import SimProactor
from perno.spi import AsyncClose, Proactor, Runtime, with_default_runtime
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SplittableStream,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsError,
    TlsListener,
    TlsProtocolPreset,
    TlsReadHalf,
    TlsServerConfig,
    TlsStream,
    TlsVerifyMode,
    TlsVersion,
    TlsWriteHalf,
)
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.spi import (
    ClientSslCtxGuard,
    ClientSslCtxOwner,
    ServerSnapshotController,
    TlsSession,
)
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _set_sim_proactor_wall_secs(
    mut io: FiberIo[SimProactor], target_secs: Int64
):
    var p = io.proactor_ptr()
    var cur_ns = p[].wall_now_ns()
    var target_ns = target_secs * Int64(1_000_000_000)
    p[].set_wall_clock_skew_ns(target_ns - cur_ns)


def _make_tls13_acceptor() raises -> TlsAcceptor:
    var s_chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(
            s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
    )
    cfg.tls_config.preset = TlsProtocolPreset.TLS_1_3_ONLY
    return TlsAcceptor(cfg^)


def _make_tls13_connector() raises -> TlsConnector:
    var cfg = TlsClientConfig()
    cfg.tls_config.preset = TlsProtocolPreset.TLS_1_3_ONLY
    var store = RootCertStore.empty()
    _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    cfg.root_store = Optional(store^)
    return TlsConnector(cfg^)


# ===-----------------------------------------------------------------------===#
# Custom SplittableStream Fixture
# ===-----------------------------------------------------------------------===#


struct _MemDuplexState(Movable):
    var a_to_b: List[UInt8]
    var b_to_a: List[UInt8]
    var max_write: Int
    var write_calls: Int
    var fail_on_write_call: Int

    def __init__(out self):
        self.a_to_b = List[UInt8]()
        self.b_to_a = List[UInt8]()
        self.max_write = 0
        self.write_calls = 0
        self.fail_on_write_call = 0


def _pop_bytes(mut src: List[UInt8], buf: Span[mut=True, UInt8, _]) -> Int:
    if len(src) == 0:
        return 0
    var n = len(buf) if len(buf) <= len(src) else len(src)
    for i in range(n):
        buf[i] = src[i]
    var rem = List[UInt8](capacity=len(src) - n)
    for i in range(n, len(src)):
        rem.append(src[i])
    src = rem^
    return n


struct _MemReadHalf(AsyncRead, Movable):
    var state: ArcPointer[_MemDuplexState]
    var is_a: Bool

    def __init__(out self, state: ArcPointer[_MemDuplexState], is_a: Bool):
        self.state = state.copy()
        self.is_a = is_a

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self.is_a:
            return _pop_bytes(self.state[].b_to_a, buf)
        return _pop_bytes(self.state[].a_to_b, buf)


struct _MemWriteHalf(AsyncWrite, Movable):
    var state: ArcPointer[_MemDuplexState]
    var is_a: Bool

    def __init__(out self, state: ArcPointer[_MemDuplexState], is_a: Bool):
        self.state = state.copy()
        self.is_a = is_a

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        self.state[].write_calls += 1
        if (
            self.state[].fail_on_write_call > 0
            and self.state[].write_calls >= self.state[].fail_on_write_call
        ):
            raise IoError.CONNRESET
        var n = len(data)
        if self.state[].max_write > 0 and n > self.state[].max_write:
            n = self.state[].max_write
        if self.is_a:
            for i in range(n):
                self.state[].a_to_b.append(data[i])
        else:
            for i in range(n):
                self.state[].b_to_a.append(data[i])
        return n

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


struct _CustomSplittable(SplittableStream):
    comptime ReadHalf = _MemReadHalf
    comptime WriteHalf = _MemWriteHalf

    var state: ArcPointer[_MemDuplexState]
    var is_a: Bool

    def __init__(out self, state: ArcPointer[_MemDuplexState], is_a: Bool):
        self.state = state.copy()
        self.is_a = is_a

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self.is_a:
            return _pop_bytes(self.state[].b_to_a, buf)
        return _pop_bytes(self.state[].a_to_b, buf)

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        var wh = _MemWriteHalf(self.state, self.is_a)
        return wh.write(io, data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        Self.ReadHalf, Self.WriteHalf
    ]:
        _ = io
        return (
            _MemReadHalf(self.state, self.is_a),
            _MemWriteHalf(self.state, self.is_a),
        )


def _handshake_sessions(mut cli: TlsSession, mut srv: TlsSession):
    for _ in range(32):
        var cs = cli.handshake_step()
        while cli.net_pending() > 0:
            var rv = cli.net_read_view()
            var wv = srv.net_write_view()
            var n = len(rv) if len(rv) <= len(wv) else len(wv)
            for i in range(n):
                wv[i] = rv[i]
            cli.net_read_commit(n)
            srv.net_write_commit(n)
        var ss = srv.handshake_step()
        while srv.net_pending() > 0:
            var rv = srv.net_read_view()
            var wv = cli.net_write_view()
            var n = len(rv) if len(rv) <= len(wv) else len(wv)
            for i in range(n):
                wv[i] = rv[i]
            srv.net_read_commit(n)
            cli.net_write_commit(n)
        if cs.is_done() and ss.is_done():
            break


def test_split_reunite_mismatch_and_custom_splittable() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_tls13_acceptor()
        var connector = _make_tls13_connector()
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    with io2.scope() as sgrp:

                        def _conn(
                            mut io3: FiberIo[SimProactor],
                            var st: TlsStream[TcpStream],
                        ) raises:
                            var rh, wh = st^.into_split(io3)
                            assert_true(rh.is_peer_of(wh))
                            assert_true(wh.is_peer_of(rh))
                            var reunited = rh^.reunite(wh^)
                            with reunited^.closing(io3) as s:
                                var buf = Array[UInt8, 16](fill=UInt8(0))
                                try:
                                    var n = s.read(io3, Span(buf))
                                    if n > 0:
                                        s.write_all(io3, Span(buf)[0:n])
                                except:
                                    pass

                        for _ in range(2):
                            var st = lptr[].accept(io2)
                            sgrp[].spawn(
                                io2, st^, _conn, usable_stack_bytes=262144
                            )

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                # Connection 1 & Connection 2: test peer mismatch rejection + valid reunite
                var c1 = connector.connect_addr(io, addr, "localhost")
                var c2 = connector.connect_addr(io, addr, "localhost")
                var r1, w1 = c1^.into_split(io)
                var r2, w2 = c2^.into_split(io)

                assert_true(r1.is_peer_of(w1))
                assert_false(r1.is_peer_of(w2))

                var mismatch = False
                try:
                    var _bad = r1^.reunite(w2^)
                    _bad^.abort(io)
                except err:
                    mismatch = err == TlsError.NOT_SPLITTABLE
                assert_true(mismatch)
                # Close surviving halves cleanly (s1/s2 on server closed cleanly after close_notify)
                r2^.close(io)
                w1^.close(io)

        # Custom SplittableStream check
        var be = OpenSsl3Backend()
        var s_chain = server_chain_pem()
        var srv_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
        )
        var s_ctrl = ServerSnapshotController(be.copy(), srv_cfg^)
        var cli_cfg = TlsClientConfig()
        cli_cfg.verify_mode = TlsVerifyMode.INSECURE_SKIP_VERIFY
        var c_owner = ClientSslCtxOwner.build(be, cli_cfg)
        var t_now = VALID_NOT_BEFORE_SECS + 10_000
        var s_sess = TlsSession.new_server(
            be, s_ctrl.acquire(), verify_time_secs=Optional(t_now)
        )
        var c_sess = TlsSession.new_client(
            be,
            ClientSslCtxGuard(c_owner^),
            "localhost",
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
            verify_time_secs=Optional(t_now),
        )
        _handshake_sessions(c_sess, s_sess)

        var st = ArcPointer(_MemDuplexState())
        var custom_cli = TlsStream[_CustomSplittable](
            _CustomSplittable(st, True), c_sess^
        )
        var custom_srv = TlsStream[_CustomSplittable](
            _CustomSplittable(st, False), s_sess^
        )
        var cr, cw = custom_cli^.into_split(io)
        var sr, sw = custom_srv^.into_split(io)
        cw.write_all(io, Bytes.from_static("custom-split-ok").as_span())
        var rbuf = Array[UInt8, 32](fill=UInt8(0))
        read_exact(sr, io, Span(rbuf)[0:15])
        assert_equal(
            String(unsafe_from_utf8=Span(rbuf)[0:15]), "custom-split-ok"
        )
        cr^.close(io)
        cw^.close(io)
        sr^.close(io)
        sw^.close(io)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


comptime _DUPLEX_BYTES: Int = 48 * 1024


def _run_duplex[P: Proactor](mut io: FiberIo[P]) raises -> Bool:
    var acceptor = _make_tls13_acceptor()
    var connector = _make_tls13_connector()
    var listener = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
    var addr = listener.local_addr()

    var total_bytes = _DUPLEX_BYTES

    with listener^.closing(io) as l:
        var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
        with io.scope() as grp:

            def _server_task(
                mut io2: FiberIo[P],
                var lp_arg: MutPointer[TlsListener, MutUntrackedOrigin],
            ) raises:
                var st = lp_arg[].accept(io2)
                var rh, wh = st^.into_split(io2)

                with io2.scope() as sgrp:

                    def _srv_writer(
                        mut io3: FiberIo[P],
                        var wh_loc: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    ) raises:
                        with wh_loc^.closing(io3) as w:
                            var payload = Bytes.from_static(
                                "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS"
                            )
                            var sent = 0
                            var half = _DUPLEX_BYTES // 2
                            while sent < half:
                                w.write_all(io3, payload.as_span())
                                sent += len(payload)
                            w[].key_update(io3, request_peer_update=True)
                            while sent < _DUPLEX_BYTES:
                                w.write_all(io3, payload.as_span())
                                sent += len(payload)

                    sgrp[].spawn(
                        io2, wh^, _srv_writer, usable_stack_bytes=262144
                    )

                    with rh^.closing(io2) as r:
                        var buf = Array[UInt8, 4096](fill=UInt8(0))
                        var got = 0
                        while got < _DUPLEX_BYTES:
                            var n = r.read(io2, Span(buf))
                            if n == 0:
                                break
                            got += n
                        assert_equal(got, _DUPLEX_BYTES)

            grp[].spawn(io, lp, _server_task, usable_stack_bytes=262144)

            var cli = connector.connect_addr(io, addr, "localhost")
            var crh, cwh = cli^.into_split(io)
            with io.scope() as cgrp:

                def _cli_writer(
                    mut io2: FiberIo[P],
                    var wh_loc: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                ) raises:
                    with wh_loc^.closing(io2) as w:
                        var payload = Bytes.from_static(
                            "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
                        )
                        var sent = 0
                        var third = _DUPLEX_BYTES // 3
                        while sent < third:
                            w.write_all(io2, payload.as_span())
                            sent += len(payload)
                        w[].key_update(io2, request_peer_update=True)
                        while sent < _DUPLEX_BYTES:
                            w.write_all(io2, payload.as_span())
                            sent += len(payload)

                cgrp[].spawn(io, cwh^, _cli_writer, usable_stack_bytes=262144)

                # Concurrent reader yields inside read() WITHOUT blocking writer or key_update!
                with crh^.closing(io) as r:
                    var buf = Array[UInt8, 4096](fill=UInt8(0))
                    var got = 0
                    while got < total_bytes:
                        var n = r.read(io, Span(buf))
                        if n == 0:
                            break
                        got += n
                    assert_equal(got, total_bytes)
    return True


def _run_duplex_live[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
    return rt.run_fiber(_run_duplex[P])


def test_concurrent_duplex_and_key_update_sim_and_live() raises:
    def _sim_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        return _run_duplex(io)

    assert_true(sim_run(_sim_entry, strict_fds=True).into_value())
    assert_true(
        with_default_runtime[Bool, _run_duplex_live](
            RuntimeConfig(num_p_shards=1)
        )
    )


def test_split_poison_propagation_and_abort() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var be = OpenSsl3Backend()
        var s_chain = server_chain_pem()
        var srv_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
        )
        var s_ctrl = ServerSnapshotController(be.copy(), srv_cfg^)
        var cli_cfg = TlsClientConfig()
        cli_cfg.verify_mode = TlsVerifyMode.INSECURE_SKIP_VERIFY
        var c_owner = ClientSslCtxOwner.build(be, cli_cfg)
        var t_now = VALID_NOT_BEFORE_SECS + 10_000
        var s_sess = TlsSession.new_server(
            be, s_ctrl.acquire(), verify_time_secs=Optional(t_now)
        )
        var c_sess = TlsSession.new_client(
            be,
            ClientSslCtxGuard(c_owner^),
            "localhost",
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
            verify_time_secs=Optional(t_now),
        )
        _handshake_sessions(c_sess, s_sess)

        var st = ArcPointer(_MemDuplexState())
        st[].max_write = 10
        st[].write_calls = 0
        st[].fail_on_write_call = 2

        var custom_cli = TlsStream[_CustomSplittable](
            _CustomSplittable(st, True), c_sess^
        )
        var rh, wh = custom_cli^.into_split(io)

        var write_failed = False
        try:
            wh.write_all(
                io,
                Bytes.from_static(
                    "long-enough-to-split-flush-and-poison"
                ).as_span(),
            )
        except:
            write_failed = True
        assert_true(write_failed)
        assert_true(wh.is_poisoned())
        assert_true(rh.is_poisoned())

        var buf = Array[UInt8, 16](fill=UInt8(0))
        var read_poisoned = False
        try:
            _ = rh.read(io, Span(buf))
        except err:
            read_poisoned = err == IoError.CONNABORTED
        assert_true(read_poisoned)
        assert_true(rh.last_tls_error() == TlsError.POISONED)
        assert_true(
            String(rh.last_error_context("split_read")).byte_length() > 0
        )

        rh^.abort(io)
        wh^.abort(io)
        s_sess.free_now()
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_split_key_update_after_write_close() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_tls13_acceptor()
        var connector = _make_tls13_connector()
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l_ref:
            with io.scope() as grp:

                def _server_task(
                    mut io2: FiberIo[SimProactor],
                    var l_ptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var srv = l_ptr[].accept(io2)
                    with srv^.closing(io2) as s_ref:
                        var drain = Array[UInt8, 16](fill=UInt8(0))
                        # Wait until client write half sends close_notify
                        var eof_n = s_ref[].read(io2, Span(drain))
                        assert_equal(eof_n, 0)
                        s_ref[].key_update(io2, request_peer_update=True)
                        s_ref[].write_all(
                            io2,
                            Bytes.from_static("after-key-update").as_span(),
                        )

                var l_ptr = l_ref._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                grp[].spawn(io, l_ptr, _server_task, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var rh, wh = cli^.into_split(io)
                # Close client write half before server requests peer KeyUpdate
                wh^.close(io)
                with rh^.closing(io) as r_ref:
                    var out = Array[UInt8, 64](fill=UInt8(0))
                    var got = 0
                    while True:
                        var sub = Span(out).unsafe_subspan(
                            offset=got, length=len(out) - got
                        )
                        var n = r_ref[].read(io, sub)
                        if n == 0:
                            break
                        got += n
                    assert_equal(got, 16)
                    assert_equal(
                        StringSpan(
                            unsafe_from_utf8=Span(out).unsafe_subspan(
                                offset=0, length=16
                            )
                        ),
                        "after-key-update",
                    )
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_split_unexpected_eof_not_masked() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_tls13_acceptor()
        var connector = _make_tls13_connector()
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l_ref:
            with io.scope() as grp:

                def _server_abort(
                    mut io2: FiberIo[SimProactor],
                    var l_ptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var srv = l_ptr[].accept(io2)
                    io2.sleep(Duration.ms(10))
                    # Abrupt TCP teardown without close_notify
                    srv^.abort(io2)

                var l_ptr = l_ref._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                grp[].spawn(io, l_ptr, _server_abort, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var rh, wh = cli^.into_split(io)
                var buf = Array[UInt8, 32](fill=UInt8(0))
                var got_connaborted = False
                try:
                    _ = rh.read(io, Span(buf))
                except err:
                    got_connaborted = err == IoError.CONNABORTED
                assert_true(got_connaborted)
                assert_true(rh.last_tls_error() == TlsError.UNEXPECTED_EOF)
                rh^.abort(io)
                wh^.abort(io)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


struct _LinearReadHalf(AsyncClose, AsyncRead, not Deinitable, Movable):
    def __init__(out self):
        pass

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        return 0

    def close[I: Io](deinit self, mut io: I) raises IoError:
        pass


struct _LinearWriteHalf(AsyncClose, AsyncWrite, not Deinitable, Movable):
    def __init__(out self):
        pass

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        io.sleep(Duration.ms(30))
        return 16 if len(data) > 16 else len(data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass

    def close[I: Io](deinit self, mut io: I) raises IoError:
        pass


struct _LinearSplittable(
    AsyncRead, AsyncWrite, not Deinitable, Movable, SplittableStream
):
    comptime ReadHalf = _LinearReadHalf
    comptime WriteHalf = _LinearWriteHalf

    def __init__(out self):
        pass

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        return 0

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return len(data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass

    def into_split[
        I: Io
    ](deinit self, mut io: I) raises IoError -> Tuple[
        _LinearReadHalf, _LinearWriteHalf
    ]:
        _ = io
        return (_LinearReadHalf(), _LinearWriteHalf())


def test_split_accessors_coalescing_deadline_and_conditional_deinit() raises:
    # Compile-time conditional Deinitable check: linear halves => linear TlsReadHalf/TlsWriteHalf
    comptime assert not conforms_to(
        TlsReadHalf[_LinearReadHalf, _LinearWriteHalf], Deinitable
    )
    comptime assert not conforms_to(
        TlsWriteHalf[_LinearReadHalf, _LinearWriteHalf], Deinitable
    )
    comptime assert conforms_to(
        TlsReadHalf[_MemReadHalf, _MemWriteHalf], Deinitable
    )
    comptime assert conforms_to(
        TlsWriteHalf[_MemReadHalf, _MemWriteHalf], Deinitable
    )

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var srv_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            ),
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=[String("h2")],
            ),
        )
        var acceptor = TlsAcceptor(srv_cfg^)
        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var cli_cfg = TlsClientConfig(
            root_store=Optional(store^),
            tls_config=TlsConfig(
                preset=TlsProtocolPreset.TLS_1_3_ONLY,
                alpn_protocols=[String("h2")],
            ),
        )
        var connector = TlsConnector(cli_cfg^)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        var expected = List[UInt8]()
        var chain = BufChain()
        for i in range(8):
            var seg = List[UInt8](length=400, fill=UInt8(0x41 + i))
            for b in seg:
                expected.append(b)
            chain.push(Bytes.copy_from(Span(seg)))
        var big = List[UInt8](length=17_000, fill=UInt8(0x5A))
        for b in big:
            expected.append(b)
        chain.push(Bytes.copy_from(Span(big)))
        var expected_len = len(expected)

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises {imm expected_len}:
                    var st = lptr[].accept(io2)
                    var rh, wh = st^.into_split(io2)
                    with rh^.closing(io2) as r:
                        with wh^.closing(io2) as w:
                            assert_equal(r.selected_alpn().value(), "h2")
                            assert_equal(w.selected_alpn().value(), "h2")
                            assert_equal(r.server_name().value(), "localhost")
                            assert_equal(w.server_name().value(), "localhost")
                            assert_true(
                                r.protocol_version()
                                == Optional(TlsVersion.TLS_1_3)
                            )
                            assert_true(
                                w.protocol_version()
                                == Optional(TlsVersion.TLS_1_3)
                            )
                            assert_false(r.is_resumed())
                            assert_false(w.is_resumed())
                            assert_true(r.fd() >= Int32(0))
                            assert_true(w.fd() >= Int32(0))
                            _ = r.peer_addr(io2)
                            _ = r.local_addr(io2)
                            _ = w.peer_addr(io2)
                            _ = w.local_addr(io2)
                            var rx = List[UInt8](
                                length=expected_len, fill=UInt8(0)
                            )
                            read_exact(r[], io2, Span(rx))
                            w.write_all(io2, Span(rx))

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var cr, cw = cli^.into_split(io)
                with cr^.closing(io) as r:
                    with cw^.closing(io) as w:
                        assert_equal(r.selected_alpn().value(), "h2")
                        assert_equal(w.selected_alpn().value(), "h2")
                        assert_equal(r.peer_addr(io).port(), addr.port())
                        assert_equal(w.peer_addr(io).port(), addr.port())
                        var wrote = w.write_chain(io, chain)
                        assert_equal(wrote, expected_len)
                        assert_true(chain.is_empty())
                        var got = List[UInt8](
                            length=expected_len, fill=UInt8(0)
                        )
                        read_exact(r[], io, Span(got))
                        for i in range(expected_len):
                            assert_equal(got[i], expected[i])

        # Single-deadline write_all + linear split halves teardown
        var be = OpenSsl3Backend()
        var s_ctrl = ServerSnapshotController(
            be.copy(),
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    s_chain.as_bytes(),
                    SERVER_KEY_PEM.as_bytes(),
                    Optional(be.copy()),
                )
            ),
        )
        var sg = s_ctrl.acquire()
        var c_owner = ClientSslCtxOwner.build(
            be, TlsClientConfig(verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY)
        )
        var cg = ClientSslCtxGuard(c_owner^)
        var t_now = VALID_NOT_BEFORE_SECS + 10_000
        var srv_sess = TlsSession.new_server(
            be, sg^, verify_time_secs=Optional(t_now)
        )
        var cli_sess = TlsSession.new_client(
            be,
            cg^,
            "localhost",
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
            verify_time_secs=Optional(t_now),
        )
        _handshake_sessions(cli_sess, srv_sess)
        var lin_tls = TlsStream[_LinearSplittable](
            _LinearSplittable(), cli_sess^
        )
        var lrh, lwh = lin_tls^.into_split(io)
        var payload = List[UInt8](length=40_000, fill=UInt8(0x42))
        var timed_out = False
        try:
            lwh.write_all(io, Span(payload), timeout=Optional(Duration.ms(50)))
        except err:
            timed_out = err == IoError.TIMED_OUT
        lrh^.abort(io)
        lwh^.abort(io)
        assert_true(
            timed_out,
            "TlsWriteHalf.write_all must enforce a single overall deadline",
        )
        _ = srv_sess^
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_split_error_paths_zero_fd_leak_and_wbio_wraparound() raises:
    """Verifies `into_split(io)` closes FDs on error (`strict_fds=True`) and 2-iovec split wraparound.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_tls13_acceptor()
        var connector = _make_tls13_connector()

        # 1. Precondition failure on un-handshaked TlsStream[TcpStream] -> INVAL, zero FD leak
        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var paddr = plain_l.local_addr()
        with plain_l^.closing(io) as pl:
            var plp = pl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _accept_and_close(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var sock = lptr[].accept(io2)
                    var b = Array[UInt8, 4](fill=UInt8(0))
                    try:
                        _ = sock.read(io2, Span(b))
                    except:
                        pass
                    sock^.close(io2)

                grp[].spawn(io, plp, _accept_and_close)
                var be = OpenSsl3Backend()
                var c_owner = ClientSslCtxOwner.build(
                    be,
                    TlsClientConfig(
                        verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY
                    ),
                )
                var raw_sess = TlsSession.new_client(
                    be,
                    ClientSslCtxGuard(c_owner^),
                    "localhost",
                    verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
                    verify_time_secs=Optional(VALID_NOT_BEFORE_SECS + 10_000),
                )
                var unhandshaked = TlsStream[TcpStream](
                    TcpStream.connect(io, paddr), raw_sess^
                )
                var got_inval = False
                try:
                    var rh, wh = unhandshaked^.into_split(io)
                    rh^.abort(io)
                    wh^.abort(io)
                except err:
                    got_inval = err == IoError.INVAL
                assert_true(got_inval)

        # 2. Precondition failure on poisoned TlsStream[TcpStream] -> CONNABORTED, zero FD leak
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var taddr = tls_l.local_addr()
        with tls_l^.closing(io) as tl:
            var tlp = tl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _tls_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    # Conn A: exchange 2 bytes so both sides complete TLS 1.3 handshake before client poisons
                    var s_a = lptr[].accept(io2)
                    var d = Array[UInt8, 4](fill=UInt8(0))
                    read_exact(s_a, io2, Span(d)[0:2])
                    s_a.write_all(io2, Span(d)[0:2])
                    try:
                        _ = s_a.read(io2, Span(d))
                    except:
                        pass
                    s_a^.abort(io2)

                    # Conn B: 2-iovec split BIO ring wraparound (10 x 19_123 B echo)
                    var s_b = lptr[].accept(io2)
                    var rh, wh = s_b^.into_split(io2)
                    with rh^.closing(io2) as r:
                        with wh^.closing(io2) as w:
                            var buf = List[UInt8](length=19_123, fill=UInt8(0))
                            for _ in range(10):
                                read_exact(r[], io2, Span(buf))
                                w.write_all(io2, Span(buf))

                grp[].spawn(io, tlp, _tls_srv, usable_stack_bytes=262144)

                # Conn A: poison stream, then attempt into_split(io) -> CONNABORTED, zero FD leak
                var poisoned_cli = connector.connect_addr(
                    io, taddr, "localhost"
                )
                poisoned_cli.write_all(io, Bytes.from_static("ok").as_span())
                var ack_a = Array[UInt8, 2](fill=UInt8(0))
                read_exact(poisoned_cli, io, Span(ack_a))
                poisoned_cli.session.poisoned = True
                var got_aborted = False
                try:
                    var rh, wh = poisoned_cli^.into_split(io)
                    rh^.abort(io)
                    wh^.abort(io)
                except err:
                    got_aborted = err == IoError.CONNABORTED
                assert_true(got_aborted)

                # Conn B: concurrent split 2-iovec BIO ring wraparound verification
                var wrap_cli = connector.connect_addr(io, taddr, "localhost")
                var cr, cw = wrap_cli^.into_split(io)
                with io.scope() as cgrp:

                    def _writer(
                        mut io3: FiberIo[SimProactor],
                        var w_half: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    ) raises:
                        with w_half^.closing(io3) as w:
                            var tx = List[UInt8](length=19_123, fill=UInt8(0))
                            for c_idx in range(10):
                                for j in range(19_123):
                                    tx[j] = UInt8((c_idx * 17 + j) & 0xFF)
                                w.write_all(io3, Span(tx))

                    cgrp[].spawn(io, cw^, _writer, usable_stack_bytes=262144)
                    with cr^.closing(io) as r:
                        var rx = List[UInt8](length=19_123, fill=UInt8(0))
                        for c_idx in range(10):
                            read_exact(r[], io, Span(rx))
                            for j in range(19_123):
                                assert_equal(
                                    rx[j], UInt8((c_idx * 17 + j) & 0xFF)
                                )
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
