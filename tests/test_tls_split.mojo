from std.collections import List
from std.memory import ArcPointer, MutPointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    SockAddr,
    TcpStream,
    run,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import AsyncRead, AsyncWrite, read_exact
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io
from perno.proactor import DefaultProactor, Proactor, SimProactor
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SplittableStream,
    TlsAcceptor,
    TlsClientConfig,
    TlsConnector,
    TlsError,
    TlsListener,
    TlsProtocolPreset,
    TlsReadHalf,
    TlsServerConfig,
    TlsStream,
    TlsVerifyMode,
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

    def into_split(deinit self) -> Tuple[Self.ReadHalf, Self.WriteHalf]:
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
                            var rh, wh = st^.into_split()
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
                var r1, w1 = c1^.into_split()
                var r2, w2 = c2^.into_split()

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
        var cr, cw = custom_cli^.into_split()
        var sr, sw = custom_srv^.into_split()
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


def test_concurrent_duplex_and_key_update_sim_and_live() raises:
    def _run_duplex[P: Proactor](mut io: FiberIo[P]) raises -> Bool:
        var acceptor = _make_tls13_acceptor()
        var connector = _make_tls13_connector()
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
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
                    var rh, wh = st^.into_split()

                    with io2.scope() as sgrp:

                        def _srv_writer(
                            mut io3: FiberIo[P],
                            var wh_loc: TlsWriteHalf[
                                OwnedReadHalf, OwnedWriteHalf
                            ],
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
                var crh, cwh = cli^.into_split()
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

                    cgrp[].spawn(
                        io, cwh^, _cli_writer, usable_stack_bytes=262144
                    )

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

    def _sim_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        return _run_duplex(io)

    def _live_entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        return _run_duplex(io)

    assert_true(sim_run(_sim_entry, strict_fds=True).into_value())
    assert_true(run(_live_entry))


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
        var rh, wh = custom_cli^.into_split()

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
                var rh, wh = cli^.into_split()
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
                var rh, wh = cli^.into_split()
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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
