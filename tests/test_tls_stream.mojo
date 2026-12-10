from std.collections import List
from std.memory import ArcPointer, MutPointer
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import (
    AsyncRead,
    AsyncWrite,
    MemStream,
    read_exact,
    write_all,
)
from perno.io.tcp import StreamHandle
from perno.io.traits import Io
from perno.proactor import SimProactor
from perno.spi import Proactor, Runtime, with_default_runtime
from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    MaybeTlsStream,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
    SniEntry,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnectionInfo,
    TlsConnector,
    TlsError,
    TlsErrorCode,
    TlsIncoming,
    TlsListener,
    TlsListenerHandle,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsStream,
    TlsVerifyMode,
    TlsVersion,
)
from perno_tls._compat import rebind_var
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.spi import (
    ClientSslCtxGuard,
    ClientSslCtxOwner,
    ServerSnapshotController,
    TlsSession,
)
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    EXPIRED_CERT_PEM,
    EXPIRED_KEY_PEM,
    EXPIRED_NOT_AFTER_SECS,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _make_acceptor(
    cert_pem: StringSpan,
    key_pem: StaticString,
    *,
    with_sni_alt: Bool = False,
) raises -> TlsAcceptor:
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
    )
    cfg.tls_config.alpn_protocols.append(String("h2"))
    cfg.tls_config.alpn_protocols.append(String("http/1.1"))
    if with_sni_alt:
        var alt_pair = CertKeyPair.from_pem_bytes(
            ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
        )
        cfg.sni_entries.append(SniEntry(String("api.perno.test"), alt_pair^))
    return TlsAcceptor(cfg^)


def _make_connector(
    *,
    alpn: StaticString = "h2",
    alpn_required: Bool = False,
    with_cache: Bool = False,
) raises -> TlsConnector:
    var cfg = TlsClientConfig()
    if alpn.byte_length() > 0:
        cfg.tls_config.alpn_protocols.append(String(alpn))
    cfg.tls_config.alpn_required = alpn_required
    var store = RootCertStore.empty()
    _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    cfg.root_store = Optional(store^)
    var conn = TlsConnector(cfg^)
    if with_cache:
        return conn.with_shard_local_cache()
    return conn^


def _set_sim_proactor_wall_secs(
    mut io: FiberIo[SimProactor], target_secs: Int64
):
    var p = io.proactor_ptr()
    var cur_ns = p[].wall_now_ns()
    var target_ns = target_secs * Int64(1_000_000_000)
    p[].set_wall_clock_skew_ns(target_ns - cur_ns)


struct _ChannelShared(Movable):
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


def _drain_list(mut src: List[UInt8], buf: Span[mut=True, UInt8, _]) -> Int:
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


struct _DuplexMemSide(AsyncRead, AsyncWrite, Movable):
    var shared: ArcPointer[_ChannelShared]
    var is_a: Bool

    def __init__(out self, shared: ArcPointer[_ChannelShared], is_a: Bool):
        self.shared = shared.copy()
        self.is_a = is_a

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if self.is_a:
            return _drain_list(self.shared[].b_to_a, buf)
        return _drain_list(self.shared[].a_to_b, buf)

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        self.shared[].write_calls += 1
        if (
            self.shared[].fail_on_write_call > 0
            and self.shared[].write_calls >= self.shared[].fail_on_write_call
        ):
            raise IoError.CONNRESET
        var n = len(data)
        if self.shared[].max_write > 0 and n > self.shared[].max_write:
            n = self.shared[].max_write
        if self.is_a:
            for i in range(n):
                self.shared[].a_to_b.append(data[i])
        else:
            for i in range(n):
                self.shared[].b_to_a.append(data[i])
        return n

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass

    def close[I: Io](deinit self, mut io: I) raises IoError:
        pass


def test_tls_stream_compact_size() raises:
    assert_true(size_of[TlsStream[TcpStream]]() < 512)


def test_sim_tcp_listener_connector_and_bufchain() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)

        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="h2", alpn_required=True)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var l_ptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server_task(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var inc, _ = lp[].accept_incoming(io2)
                    with inc^.handshake_closing(io2) as srv:
                        var s_info = srv.connection_info()
                        assert_true(s_info.alpn == Optional(String("h2")))
                        var buf = Array[UInt8, 4096](fill=UInt8(0))
                        var total_read = 0
                        while total_read < 40_960:
                            var n = srv.read(io2, Span(buf))
                            if n == 0:
                                break
                            srv.write_all(io2, Span(buf)[0:n])
                            total_read += n
                        assert_true(total_read >= 40_960)

                grp[].spawn(io, l_ptr, _server_task, usable_stack_bytes=262144)

                var stream = connector.connect_addr(io, addr, "localhost")
                with stream^.closing(io) as cli:
                    var c_info = cli.connection_info()
                    assert_true(c_info.alpn == Optional(String("h2")))
                    assert_true(c_info.sni == Optional(String("localhost")))
                    assert_true(c_info.peer_verified)
                    assert_true(c_info.peer_cert_der is not None)
                    assert_true(c_info.peer_subject is not None)
                    assert_true(c_info.peer_issuer is not None)

                    var chain = BufChain()
                    var chunk = Bytes.from_static(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    )
                    for _ in range(640):
                        chain.push(chunk.copy())
                    var expected_len = len(chain)
                    _ = cli.write_chain(io, chain)

                    var got = 0
                    var rbuf = Array[UInt8, 4096](fill=UInt8(0))
                    while got < expected_len:
                        var n = cli.read(io, Span(rbuf))
                        if n == 0:
                            break
                        got += n
                    assert_equal(got, expected_len)
        return True

    var res = sim_run(_entry, strict_fds=True)
    assert_true(res^.into_value())


def _run_live_loopback_sni_resumption[
    P: Proactor
](mut rt: Runtime[P]) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises -> Bool:
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(
            s_chain, SERVER_KEY_PEM, with_sni_alt=True
        )
        var connector = _make_connector(alpn="h2", with_cache=True)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var l_ptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server_task(
                    mut io2: FiberIo[P],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    for _ in range(3):
                        var srv_stream = lp[].accept(io2)
                        with srv_stream^.closing(io2) as srv:
                            var msg = Bytes.from_static("ok-resumption")
                            srv.write_all(io2, msg.as_span())
                            var req = Array[UInt8, 16](fill=UInt8(0))
                            var n = srv.read(io2, Span(req))
                            if n > 0:
                                srv.write_all(io2, Span(req)[0:n])

                grp[].spawn(io, l_ptr, _server_task, usable_stack_bytes=262144)

                # Connection 1: initial full handshake
                var s1 = connector.connect_addr(io, addr, "localhost")
                with s1^.closing(io) as c1:
                    assert_false(c1.connection_info().resumed)
                    var rbuf = Array[UInt8, 32](fill=UInt8(0))
                    read_exact(c1[], io, Span(rbuf)[0:13])
                    c1.write_all(io, Bytes.from_static("ping").as_span())
                    read_exact(c1[], io, Span(rbuf)[0:4])
                assert_true(connector.cache_len() >= 1)

                # Connection 2: should resume via TLS 1.3 ticket cached above
                var s2 = connector.connect_addr(io, addr, "localhost")
                with s2^.closing(io) as c2:
                    assert_true(c2.connection_info().resumed)
                    var rbuf2 = Array[UInt8, 32](fill=UInt8(0))
                    read_exact(c2[], io, Span(rbuf2)[0:13])
                    c2.write_all(io, Bytes.from_static("ping").as_span())
                    read_exact(c2[], io, Span(rbuf2)[0:4])

                # Connection 3: SNI dispatch to ALT_CERT_PEM (api.perno.test)
                var s3 = connector.connect_addr(io, addr, "api.perno.test")
                with s3^.closing(io) as c3:
                    var info3 = c3.connection_info()
                    assert_true(info3.sni == Optional(String("api.perno.test")))
                    assert_true(info3.peer_verified)
                    var rbuf3 = Array[UInt8, 32](fill=UInt8(0))
                    read_exact(c3[], io, Span(rbuf3)[0:13])
                    c3.write_all(io, Bytes.from_static("ping").as_span())
                    read_exact(c3[], io, Span(rbuf3)[0:4])
        return True

    return rt.run_fiber(_entry)


def test_live_loopback_sni_and_session_resumption() raises:
    assert_true(
        with_default_runtime[Bool, _run_live_loopback_sni_resumption](
            RuntimeConfig(num_p_shards=1)
        )
    )


def test_dst_clock_hook_expired_and_valid() raises:
    # 1) Valid window under SimProactor DST wall clock -> handshake succeeds
    def _valid_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, EXPIRED_NOT_AFTER_SECS - 10_000)
        var acceptor = _make_acceptor(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
        var connector = _make_connector(alpn="")
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()
        with listener^.closing(io) as l:
            var l_ptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lp[].accept(io2)
                    st^.close(io2)

                grp[].spawn(io, l_ptr, _srv, usable_stack_bytes=262144)
                var cli = connector.connect_addr(
                    io, addr, "expired.example.com"
                )
                cli^.close(io)
        return True

    assert_true(sim_run(_valid_entry, strict_fds=True).into_value())

    # 2) Expired window under SimProactor DST wall clock -> client raises EXPIRED_CERT, zero FD leaks
    def _expired_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, EXPIRED_NOT_AFTER_SECS + 10_000)
        var acceptor = _make_acceptor(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
        var connector = _make_connector(alpn="")
        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        with tcp_l^.closing(io) as l:
            var l_ptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var acc_copy = acceptor.copy()
            with io.scope(fail_fast=False) as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TcpListener, MutUntrackedOrigin], TlsAcceptor
                    ],
                ) raises:
                    var sock = arg[0][].accept(io2)
                    try:
                        var st = arg[1].accept(io2, sock^)
                        st^.close(io2)
                    except:
                        pass

                grp[].spawn(
                    io, (l_ptr, acc_copy^), _srv, usable_stack_bytes=262144
                )
                var got_expired = False
                var cli_opt: Optional[TlsStream[TcpStream]] = None
                try:
                    cli_opt = Optional(
                        connector.connect_addr(io, addr, "expired.example.com")
                    )
                except err:
                    got_expired = (
                        err == TlsError.EXPIRED_CERT
                        or err == TlsError.CERT_VERIFY_FAILED
                    )
                if case .some(var cli) = cli_opt^:
                    cli^.close(io)
                assert_true(got_expired)
        return True

    assert_true(sim_run(_expired_entry, strict_fds=True).into_value())


def test_fd_leak_zero_on_cancel_timeout_and_poison() raises:
    def _cancel_timeout_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="")

        # Subcase 1: Server acceptor timeout when peer never sends ClientHello
        var tcp_l1 = TcpListener.bind(io, SockAddr.loopback(0))
        var addr1 = tcp_l1.local_addr()
        with tcp_l1^.closing(io) as l1:
            with io.scope() as grp:

                def _client_stall(
                    mut io2: FiberIo[SimProactor], var target: SockAddr
                ) raises:
                    var s = TcpStream.connect(io2, target)
                    io2.sleep(Duration.ms(80))
                    s^.close(io2)

                grp[].spawn(io, addr1.copy(), _client_stall)
                var raw_srv = l1[].accept(io)
                var timed_out = False
                try:
                    var _tls = acceptor.accept(
                        io,
                        raw_srv^,
                        timeout=Optional(Duration.ms(20)),
                    )
                    _tls^.abort(io)
                except err:
                    timed_out = err == TlsError.from_io_error(IoError.TIMED_OUT)
                assert_true(timed_out)

        # Subcase 2a: Pre-cancelled StopToken rejects connect_addr immediately
        var stop_src = StopSource()
        _ = stop_src.request_stop(io.worker())
        var pre_canceled = False
        try:
            var _cli = connector.connect_addr(
                io, addr1, "localhost", stop_token=stop_src.token()
            )
            _cli^.abort(io)
        except err:
            pre_canceled = err == TlsError.from_io_error(IoError.STOPPED)
        assert_true(pre_canceled)

        # Subcase 2b: Mid-handshake StopToken cancels after TCP connect and closes FD
        var mid_stop = StopSource()
        var mid_tok = mid_stop.token()
        var tcp_l2 = TcpListener.bind(io, SockAddr.loopback(0))
        var addr2 = tcp_l2.local_addr()
        with tcp_l2^.closing(io) as l2:
            var l2_ptr = l2._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var stop_ptr = Pointer(to=mid_stop).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _srv_accept_stall(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TcpListener, MutUntrackedOrigin],
                        MutPointer[StopSource, MutUntrackedOrigin],
                    ],
                ) raises:
                    var s = arg[0][].accept(io2)
                    io2.sleep(Duration.ms(10))
                    _ = arg[1][].request_stop(io2.worker())
                    io2.sleep(Duration.ms(20))
                    s^.close(io2)

                grp[].spawn(io, (l2_ptr, stop_ptr), _srv_accept_stall)
                var canceled = False
                try:
                    var _cli = connector.connect_addr(
                        io, addr2, "localhost", stop_token=mid_tok
                    )
                    _cli^.abort(io)
                except err:
                    canceled = err == TlsError.from_io_error(IoError.STOPPED)
                assert_true(canceled)
        _ = mid_stop

        # Subcase 3: Partial ciphertext write failure poisons TlsStream explicitly
        var be = OpenSsl3Backend()
        var cfg_s = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
        )
        var s_ctrl = ServerSnapshotController(be.copy(), cfg_s^)
        var sg = s_ctrl.acquire()
        var cli_cfg = TlsClientConfig()
        cli_cfg.verify_mode = TlsVerifyMode.INSECURE_SKIP_VERIFY
        var c_owner = ClientSslCtxOwner.build(be, cli_cfg)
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
        for _ in range(32):
            var cs = cli_sess.handshake_step()
            while cli_sess.net_pending() > 0:
                var rv = cli_sess.net_read_view()
                var wv = srv_sess.net_write_view()
                var n = len(rv) if len(rv) <= len(wv) else len(wv)
                for i in range(n):
                    wv[i] = rv[i]
                cli_sess.net_read_commit(n)
                srv_sess.net_write_commit(n)
            var ss = srv_sess.handshake_step()
            while srv_sess.net_pending() > 0:
                var rv = srv_sess.net_read_view()
                var wv = cli_sess.net_write_view()
                var n = len(rv) if len(rv) <= len(wv) else len(wv)
                for i in range(n):
                    wv[i] = rv[i]
                srv_sess.net_read_commit(n)
                cli_sess.net_write_commit(n)
            if cs.is_done() and ss.is_done():
                break

        var ch = ArcPointer(_ChannelShared())
        ch[].max_write = 12
        ch[].write_calls = 0
        ch[].fail_on_write_call = 2
        var side_a = _DuplexMemSide(ch, True)
        var tls_a = TlsStream[_DuplexMemSide](side_a^, cli_sess^)
        with tls_a^.closing(io) as guarded:
            var write_failed = False
            try:
                guarded.write_all(
                    io,
                    Bytes.from_static(
                        "payload-longer-than-twelve-bytes-to-force-partial-flush"
                    ).as_span(),
                )
            except:
                write_failed = True
            assert_true(write_failed)
            assert_true(guarded.is_poisoned())
            var poisoned_err = False
            try:
                _ = guarded.write(io, Bytes.from_static("x").as_span())
            except err2:
                poisoned_err = err2 == IoError.CONNABORTED
            assert_true(poisoned_err)
            assert_true(guarded.last_tls_error() == TlsError.POISONED)

        # Also validate TlsStream[MemStream] compiles and operates as AsyncRead/AsyncWrite
        var ms = MemStream("")
        var ms_tls = TlsStream[MemStream](ms^, srv_sess^)
        assert_true(ms_tls.is_handshake_done())
        ms_tls^.abort(io)

        return True

    assert_true(sim_run(_cancel_timeout_entry, strict_fds=True).into_value())


def test_unexpected_eof_not_masked() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var p = io.proactor_ptr()
        var cur_ns = p[].wall_now_ns()
        p[].set_wall_clock_skew_ns(
            (VALID_NOT_BEFORE_SECS + 10_000) * Int64(1_000_000_000) - cur_ns
        )

        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="h2")
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l_ref:
            with io.scope() as grp:

                def _srv_abort(
                    mut io2: FiberIo[SimProactor],
                    var l_ptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var srv = l_ptr[].accept(io2)
                    io2.sleep(Duration.ms(10))
                    srv^.abort(io2)

                var l_ptr = l_ref._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                grp[].spawn(io, l_ptr, _srv_abort, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var buf = Array[UInt8, 32](fill=UInt8(0))
                var got_connaborted = False
                try:
                    _ = cli.read(io, Span(buf))
                except err:
                    got_connaborted = err == IoError.CONNABORTED
                assert_true(got_connaborted)
                assert_true(cli.last_tls_error() == TlsError.UNEXPECTED_EOF)
                cli^.abort(io)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


struct _SlowChunkedStream(AsyncRead, AsyncWrite, Movable):
    """Test transport that sleeps on each small write to verify single-deadline write_all.
    """

    var writes: Int

    def __init__(out self):
        self.writes = 0

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        return 0

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        io.sleep(Duration.ms(30))
        self.writes += 1
        return 16 if len(data) > 16 else len(data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


def test_io_timeout_decoupled_and_single_deadline_write_all() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="h2")

        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        with tcp_l^.closing(io) as l:
            var l_ptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var acc_copy = acceptor.copy()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TcpListener, MutUntrackedOrigin], TlsAcceptor
                    ],
                ) raises:
                    var raw = arg[0][].accept(io2)
                    var srv = arg[1].accept(
                        io2, raw^, timeout=Optional(Duration.secs(5))
                    )
                    # Handshake timeout MUST NOT persist as post-handshake io_timeout!
                    assert_true(srv.io_timeout is None)
                    srv^.close(io2)

                grp[].spawn(
                    io, (l_ptr, acc_copy^), _srv, usable_stack_bytes=262144
                )
                var raw_cli = TcpStream.connect(io, addr)
                var cli = connector.connect(
                    io,
                    raw_cli^,
                    "localhost",
                    timeout=Optional(Duration.secs(5)),
                )
                # Handshake timeout MUST NOT persist as post-handshake io_timeout!
                assert_true(cli.io_timeout is None)
                cli^.close(io)

        # Single-deadline write_all: 4x16B chunks each sleeping 30ms exceeds 50ms total deadline
        var be = OpenSsl3Backend()
        var cfg_s = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(),
                SERVER_KEY_PEM.as_bytes(),
                Optional(be.copy()),
            )
        )
        var s_ctrl = ServerSnapshotController(be.copy(), cfg_s^)
        var sg = s_ctrl.acquire()
        var cli_cfg = TlsClientConfig(
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY
        )
        var c_owner = ClientSslCtxOwner.build(be, cli_cfg)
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
        for _ in range(32):
            var cs = cli_sess.handshake_step()
            while cli_sess.net_pending() > 0:
                var rv = cli_sess.net_read_view()
                var wv = srv_sess.net_write_view()
                var n = len(rv) if len(rv) <= len(wv) else len(wv)
                for i in range(n):
                    wv[i] = rv[i]
                cli_sess.net_read_commit(n)
                srv_sess.net_write_commit(n)
            var ss = srv_sess.handshake_step()
            while srv_sess.net_pending() > 0:
                var rv = srv_sess.net_read_view()
                var wv = cli_sess.net_write_view()
                var n = len(rv) if len(rv) <= len(wv) else len(wv)
                for i in range(n):
                    wv[i] = rv[i]
                srv_sess.net_read_commit(n)
                cli_sess.net_write_commit(n)
            if cs.is_done() and ss.is_done():
                break

        var slow = TlsStream[_SlowChunkedStream](
            _SlowChunkedStream(), cli_sess^
        )
        var big = List[UInt8](length=40_000, fill=UInt8(0x41))
        var timed_out = False
        try:
            slow.write_all(io, Span(big), timeout=Optional(Duration.ms(50)))
        except err:
            timed_out = err == IoError.TIMED_OUT
        assert_true(
            timed_out,
            "TlsStream.write_all must enforce a single overall deadline",
        )
        slow^.abort(io)
        _ = srv_sess^
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_write_chain_coalescing_accessors_and_cert_chain_rfc4514() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="h2", alpn_required=True)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        # Build a mixed payload: 10 small segments + 18 KiB large segment + 4 small segments
        var expected = List[UInt8]()
        var chain = BufChain()
        for i in range(10):
            var chunk = List[UInt8](length=500, fill=UInt8(0x30 + i))
            for b in chunk:
                expected.append(b)
            chain.push(Bytes.copy_from(Span(chunk)))
        var large = List[UInt8](length=18_000, fill=UInt8(0x7A))
        for b in large:
            expected.append(b)
        chain.push(Bytes.copy_from(Span(large)))
        for i in range(4):
            var tail = List[UInt8](length=300, fill=UInt8(0x61 + i))
            for b in tail:
                expected.append(b)
            chain.push(Bytes.copy_from(Span(tail)))
        var expected_len = len(expected)

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises {imm expected_len}:
                    var st = lptr[].accept(io2)
                    assert_true(st.fd() >= Int32(0))
                    assert_equal(st.selected_alpn().value(), "h2")
                    assert_equal(st.server_name().value(), "localhost")
                    assert_true(
                        st.protocol_version() == Optional(TlsVersion.TLS_1_3)
                    )
                    assert_false(st.is_resumed())
                    assert_false(st.is_read_eof())
                    _ = st.peer_addr(io2)
                    _ = st.local_addr(io2)
                    with st^.closing(io2) as s:
                        assert_equal(s.selected_alpn().value(), "h2")
                        assert_equal(s.server_name().value(), "localhost")
                        assert_true(s.fd() >= Int32(0))
                        _ = s.peer_addr(io2)
                        _ = s.local_addr(io2)
                        var rx = List[UInt8](length=expected_len, fill=UInt8(0))
                        read_exact(s[], io2, Span(rx))
                        s.write_all(io2, Span(rx))

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                assert_equal(cli.selected_alpn().value(), "h2")
                assert_equal(cli.server_name().value(), "localhost")
                assert_true(
                    cli.protocol_version() == Optional(TlsVersion.TLS_1_3)
                )
                assert_false(cli.is_resumed())
                assert_false(cli.is_read_eof())
                assert_true(cli.fd() >= Int32(0))
                assert_equal(cli.peer_addr(io).port(), addr.port())
                _ = cli.local_addr(io)

                # Verify full peer cert chain (leaf + intermediate, deduplicated) & RFC 4514 DN
                var info = cli.connection_info()
                assert_equal(len(info.peer_cert_chain_der), 2)
                assert_equal(
                    len(info.peer_cert_chain_der[0]),
                    len(info.peer_cert_der.value()),
                )
                var subj = info.peer_subject.value()
                assert_equal(subj, "CN=localhost")
                assert_false(subj.startswith("/"))
                assert_true(info.peer_issuer.value().startswith("CN="))

                with cli^.closing(io) as c:
                    var wrote = c.write_chain(io, chain)
                    assert_equal(wrote, expected_len)
                    assert_true(chain.is_empty())
                    var got = List[UInt8](length=expected_len, fill=UInt8(0))
                    read_exact(c[], io, Span(got))
                    for i in range(expected_len):
                        assert_equal(got[i], expected[i])
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_close_wait_peer_close_notify_bounded_timeout() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)

        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var cli_cfg = TlsClientConfig(
            root_store=Optional(store^),
            tls_config=TlsConfig(wait_for_peer_close_notify=True),
        )
        var connector = TlsConnector(cli_cfg^)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _silent_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    # Hold socket open for 10s without sending close_notify
                    io2.sleep(Duration.secs(10))
                    st^.abort(io2)

                grp[].spawn(io, lp, _silent_srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                assert_true(cli.io_timeout is None)
                var t0 = io.proactor_ptr()[].wall_now_ns()
                # close_timeout=None AND io_timeout=None MUST NOT hang forever
                var got_timeout = False
                try:
                    cli^.close(io)
                except err:
                    got_timeout = err == IoError.TIMED_OUT
                var elapsed_ns = io.proactor_ptr()[].wall_now_ns() - t0
                assert_true(got_timeout)
                # Bounded near DEFAULT_CLOSE_NOTIFY_TIMEOUT (5s), well under peer's 10s sleep
                assert_true(elapsed_ns >= Int64(4_000_000_000))
                assert_true(elapsed_ns < Int64(8_000_000_000))
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_tls12_handshake_roundtrip_and_ticket_resumption() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var srv_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            ),
            enable_tickets=True,
            tls_config=TlsConfig(
                min_version=TlsVersion.TLS_1_2,
                max_version=TlsVersion.TLS_1_2,
                alpn_protocols=[String("http/1.1")],
            ),
        )
        var acceptor = TlsAcceptor(srv_cfg^)

        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var cli_cfg = TlsClientConfig(
            root_store=Optional(store^),
            session_cache=SessionCacheConfig(
                max_entries=8,
                ttl=Duration.secs(60),
                mode=SessionCacheMode.SHARED,
            ),
            tls_config=TlsConfig(
                min_version=TlsVersion.TLS_1_2,
                max_version=TlsVersion.TLS_1_2,
                alpn_protocols=[String("http/1.1")],
            ),
        )
        var connector = TlsConnector(cli_cfg^)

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
                    for _ in range(2):
                        var st = lptr[].accept(io2)
                        with st^.closing(io2) as s:
                            assert_true(
                                s.protocol_version()
                                == Optional(TlsVersion.TLS_1_2)
                            )
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            read_exact(s[], io2, Span(buf)[0:5])
                            s.write_all(io2, Span(buf)[0:5])

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                # Conn 1: full TLS 1.2 handshake -> issues stateless session ticket
                var c1 = connector.connect_addr(io, addr, "localhost")
                with c1^.closing(io) as s1:
                    assert_true(
                        s1.protocol_version() == Optional(TlsVersion.TLS_1_2)
                    )
                    assert_equal(s1.selected_alpn().value(), "http/1.1")
                    assert_false(s1.is_resumed())
                    s1.write_all(io, Bytes.from_static("tls12").as_span())
                    var rx = Array[UInt8, 16](fill=UInt8(0))
                    read_exact(s1[], io, Span(rx)[0:5])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx)[0:5]), "tls12"
                    )

                # Conn 2: TLS 1.2 ticket resumption
                var c2 = connector.connect_addr(io, addr, "localhost")
                with c2^.closing(io) as s2:
                    assert_true(
                        s2.protocol_version() == Optional(TlsVersion.TLS_1_2)
                    )
                    assert_true(s2.is_resumed())
                    s2.write_all(io, Bytes.from_static("resum").as_span())
                    var rx2 = Array[UInt8, 16](fill=UInt8(0))
                    read_exact(s2[], io, Span(rx2)[0:5])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx2)[0:5]), "resum"
                    )
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_probe_idle_healthy_live_and_sim() raises:
    """Verifies `probe_idle_healthy(io)` across all 5 states on both SimProactor and live OS.
    """

    def _run_probe_suite[P: Proactor](mut io: FiberIo[P]) raises -> Bool:
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector()

        # --- Part A: TLS stream & MaybeTlsStream(Tls) (5 scenarios) ---
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var taddr = tls_l.local_addr()
        with tls_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _tls_srv(
                    mut io2: FiberIo[P],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    # 1. Healthy idle + TLS 1.3 KeyUpdate + echo
                    var s1 = lptr[].accept(io2)
                    with s1^.closing(io2) as st:
                        var b1 = Array[UInt8, 8](fill=UInt8(0))
                        # Wait for client's first probe to finish, then trigger KeyUpdate
                        read_exact(st[], io2, Span(b1)[0:2])
                        st[].key_update(io2, request_peer_update=True)
                        # Wait for client's second roundtrip after KeyUpdate probe
                        read_exact(st[], io2, Span(b1)[0:4])
                        st.write_all(io2, Span(b1)[0:4])

                    # 2. Clean peer close (close_notify)
                    var s2 = lptr[].accept(io2)
                    s2^.close(io2)

                    # 3. Abrupt peer abort (no close_notify)
                    var s3 = lptr[].accept(io2)
                    s3^.abort(io2)

                    # 4. Unsolicited application bytes while client thinks conn is idle
                    var s4 = lptr[].accept(io2)
                    with s4^.closing(io2) as st4:
                        st4.write_all(
                            io2, Bytes.from_static("unsolicited").as_span()
                        )
                        io2.sleep(Duration.ms(60))

                grp[].spawn(io, lp, _tls_srv, usable_stack_bytes=262144)

                # 1. Healthy idle + KeyUpdate absorption via MaybeTlsStream(Tls)
                var c1 = MaybeTlsStream[TcpStream].tls(
                    connector.connect_addr(io, taddr, "localhost")
                )
                with c1^.closing(io) as s1:
                    io.sleep(Duration.ms(15))
                    # Absorbs TLS 1.3 NewSessionTicket silently & reports healthy
                    assert_true(s1.probe_idle_healthy(io))
                    s1.write_all(io, Bytes.from_static("go").as_span())
                    io.sleep(Duration.ms(25))
                    # Absorbs server's KeyUpdate + flushes response silently & reports healthy
                    assert_true(s1.probe_idle_healthy(io))
                    s1.write_all(io, Bytes.from_static("echo").as_span())
                    var rx1 = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s1[], io, Span(rx1)[0:4])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx1)[0:4]), "echo"
                    )

                # 2. Clean peer close_notify -> False & is_read_eof() == True
                var c2 = connector.connect_addr(io, taddr, "localhost")
                with c2^.closing(io) as s2:
                    io.sleep(Duration.ms(25))
                    assert_false(s2.probe_idle_healthy(io))
                    assert_true(s2.is_read_eof())

                # 3. Abrupt peer abort -> False
                var c3 = connector.connect_addr(io, taddr, "localhost")
                io.sleep(Duration.ms(25))
                assert_false(c3.probe_idle_healthy(io))
                c3^.abort(io)

                # 4. Unsolicited application bytes while idle -> False
                var c4 = MaybeTlsStream[TcpStream].tls(
                    connector.connect_addr(io, taddr, "localhost")
                )
                io.sleep(Duration.ms(25))
                assert_false(c4.probe_idle_healthy(io))
                c4^.abort(io)

        # --- Part B: Plain MaybeTlsStream (healthy, peer FIN, unsolicited bytes) ---
        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var paddr = plain_l.local_addr()
        with plain_l^.closing(io) as pl:
            var plp = pl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _plain_srv(
                    mut io2: FiberIo[P],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    # 1. Healthy idle then echo
                    var p1 = lptr[].accept(io2)
                    with p1^.closing(io2) as sp1:
                        var b = Array[UInt8, 4](fill=UInt8(0))
                        read_exact(sp1[], io2, Span(b))
                        write_all(sp1[], io2, Span(b))

                    # 2. Peer FIN
                    var p2 = lptr[].accept(io2)
                    p2^.close(io2)

                    # 3. Unsolicited bytes
                    var p3 = lptr[].accept(io2)
                    with p3^.closing(io2) as sp3:
                        write_all(
                            sp3[], io2, Bytes.from_static("junk").as_span()
                        )
                        io2.sleep(Duration.ms(60))

                grp[].spawn(io, plp, _plain_srv)

                # 1. Healthy plain -> True & subsequent echo works
                var mp1 = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, paddr)
                )
                with mp1^.closing(io) as m1:
                    io.sleep(Duration.ms(15))
                    assert_true(m1.probe_idle_healthy(io))
                    m1.write_all(io, Bytes.from_static("okay").as_span())
                    var rx = Array[UInt8, 4](fill=UInt8(0))
                    read_exact(m1[], io, Span(rx))
                    assert_equal(String(unsafe_from_utf8=Span(rx)), "okay")

                # 2. Peer FIN -> False & is_read_eof() == True
                var mp2 = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, paddr)
                )
                with mp2^.closing(io) as m2:
                    io.sleep(Duration.ms(25))
                    assert_false(m2.probe_idle_healthy(io))
                    assert_true(m2.is_read_eof())

                # 3. Unsolicited bytes -> False
                var mp3 = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, paddr)
                )
                io.sleep(Duration.ms(25))
                assert_false(mp3.probe_idle_healthy(io))
                mp3^.abort(io)
        return True

    def _sim_entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        return _run_probe_suite(io)

    assert_true(sim_run(_sim_entry, strict_fds=True).into_value())

    def _live_entry[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
        return rt.run_fiber(_run_probe_suite[P])

    assert_true(
        with_default_runtime[Bool, _live_entry](RuntimeConfig(num_p_shards=1))
    )


def test_connect_addr_deadline_wbio_wraparound_and_abort_sync() raises:
    """Tests `connect_addr` shared deadline/cancel, 2-iovec BIO ring wraparound, and `abort_sync`.
    """

    # 1. connect_addr pre-cancelled StopToken + hanging ServerHello single deadline (strict_fds=True)
    def _sim_connect_and_wrap(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector()

        # Pre-cancelled StopToken -> STOPPED, zero FD leak
        var stop_src = StopSource()
        _ = stop_src.request_stop(io.worker())
        var got_stop = False
        try:
            var st = connector.connect_addr(
                io,
                SockAddr.loopback(1),
                "localhost",
                timeout=Optional(Duration.secs(1)),
                stop_token=stop_src.token(),
            )
            st^.abort(io)
        except err:
            got_stop = err == TlsError.from_io_error(IoError.STOPPED)
        assert_true(got_stop)

        # Hanging TCP peer that accepts TCP but never responds with ServerHello -> single deadline
        var hang_l = TcpListener.bind(io, SockAddr.loopback(0))
        var hang_addr = hang_l.local_addr()
        with hang_l^.closing(io) as hl:
            var hlp = hl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _hang_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var sock = lptr[].accept(io2)
                    io2.sleep(Duration.ms(200))
                    sock^.close(io2)

                grp[].spawn(io, hlp, _hang_srv)
                var t0 = io.io_now_ns()
                var got_to = False
                try:
                    var st = connector.connect_addr(
                        io,
                        hang_addr,
                        "localhost",
                        timeout=Optional(Duration.ms(40)),
                    )
                    st^.abort(io)
                except err:
                    got_to = err == TlsError.from_io_error(IoError.TIMED_OUT)
                var elapsed_ms = (io.io_now_ns() - t0) // UInt64(1_000_000)
                assert_true(got_to)
                assert_true(
                    elapsed_ms >= UInt64(35) and elapsed_ms < UInt64(150)
                )

        # 2-iovec `_flush_wbio` BIO ring wraparound: 12 x 19_123 B (~229 KiB) across 32 KiB ring
        comptime _CHUNK_LEN: Int = 19_123
        comptime _NUM_CHUNKS: Int = 12
        comptime _TOTAL_LEN: Int = _CHUNK_LEN * _NUM_CHUNKS
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var taddr = tls_l.local_addr()
        with tls_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _wrap_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var buf = List[UInt8](length=_CHUNK_LEN, fill=UInt8(0))
                        for c_idx in range(_NUM_CHUNKS):
                            read_exact(s[], io2, Span(buf))
                            for j in range(_CHUNK_LEN):
                                assert_equal(
                                    buf[j], UInt8((c_idx * 31 + j) & 0xFF)
                                )
                        s.write_all(io2, Bytes.from_static("wrap-ok").as_span())

                grp[].spawn(io, lp, _wrap_srv, usable_stack_bytes=262144)
                var cli = connector.connect_addr(io, taddr, "localhost")
                with cli^.closing(io) as c:
                    var tx = List[UInt8](length=_CHUNK_LEN, fill=UInt8(0))
                    for c_idx in range(_NUM_CHUNKS):
                        for j in range(_CHUNK_LEN):
                            tx[j] = UInt8((c_idx * 31 + j) & 0xFF)
                        c.write_all(io, Span(tx))
                    var ack = Array[UInt8, 7](fill=UInt8(0))
                    read_exact(c[], io, Span(ack))
                    assert_equal(String(unsafe_from_utf8=Span(ack)), "wrap-ok")
        return True

    assert_true(sim_run(_sim_connect_and_wrap, strict_fds=True).into_value())

    # 2. Live OS loopback `abort_sync()` on TlsStream & MaybeTlsStream (Plain + TLS)
    def _live_abort_sync[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            var s_chain = server_chain_pem()
            var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
            var connector = _make_connector()
            var tls_l = TlsListener.bind(
                io, SockAddr.loopback(0), acceptor.copy()
            )
            var taddr = tls_l.local_addr()
            var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
            var paddr = plain_l.local_addr()

            with tls_l^.closing(io) as tl:
                var tlp = tl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                with plain_l^.closing(io) as pl:
                    var plp = pl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                    with io.scope() as grp:

                        def _tsrv(
                            mut io2: FiberIo[P],
                            var lptr: MutPointer[
                                TlsListener, MutUntrackedOrigin
                            ],
                        ) raises:
                            with io2.scope() as sgrp:

                                def _handle(
                                    mut io3: FiberIo[P],
                                    var s: TlsStream[TcpStream],
                                ) raises:
                                    var b = Array[UInt8, 4](fill=UInt8(0))
                                    read_exact(s, io3, Span(b)[0:2])
                                    s.write_all(io3, Span(b)[0:2])
                                    try:
                                        _ = s.read(io3, Span(b))
                                    except:
                                        pass
                                    s^.abort(io3)

                                for _ in range(2):
                                    var s = lptr[].accept(io2)
                                    sgrp[].spawn(
                                        io2,
                                        s^,
                                        _handle,
                                        usable_stack_bytes=262144,
                                    )

                        def _psrv(
                            mut io2: FiberIo[P],
                            var lptr: MutPointer[
                                TcpListener, MutUntrackedOrigin
                            ],
                        ) raises:
                            var s = lptr[].accept(io2)
                            var b = Array[UInt8, 4](fill=UInt8(0))
                            read_exact(s, io2, Span(b)[0:2])
                            write_all(s, io2, Span(b)[0:2])
                            try:
                                _ = s.read(io2, Span(b))
                            except:
                                pass
                            s^.close(io2)

                        grp[].spawn(io, tlp, _tsrv, usable_stack_bytes=262144)
                        grp[].spawn(io, plp, _psrv)

                        # Open all 3 live connections before calling emergency abort_sync()
                        # so no subsequent socket reuses an FD whose proactor state wasn't cleared.
                        var c1 = connector.connect_addr(io, taddr, "localhost")
                        c1.write_all(io, Bytes.from_static("ok").as_span())
                        var r1 = Array[UInt8, 2](fill=UInt8(0))
                        read_exact(c1, io, Span(r1))

                        var c2 = MaybeTlsStream[TcpStream].tls(
                            connector.connect_addr(io, taddr, "localhost")
                        )
                        c2.write_all(io, Bytes.from_static("ok").as_span())
                        var r2 = Array[UInt8, 2](fill=UInt8(0))
                        read_exact(c2, io, Span(r2))

                        var c3 = MaybeTlsStream[TcpStream].plain(
                            TcpStream.connect(io, paddr)
                        )
                        c3.write_all(io, Bytes.from_static("ok").as_span())
                        var r3 = Array[UInt8, 2](fill=UInt8(0))
                        read_exact(c3, io, Span(r3))

                        # Emergency abort_sync() on all 3 + idempotent second call
                        c1.abort_sync()
                        c1.abort_sync()
                        assert_true(c1.is_poisoned())
                        c1^.abort(io)

                        c2.abort_sync()
                        assert_true(c2.is_closed())
                        c2^.abort(io)

                        c3.abort_sync()
                        assert_true(c3.is_closed())
                        c3^.abort(io)
            return True

        return rt.run_fiber(_entry)

    assert_true(
        with_default_runtime[Bool, _live_abort_sync](
            RuntimeConfig(num_p_shards=1)
        )
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
