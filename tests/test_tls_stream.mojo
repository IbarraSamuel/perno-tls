from std.atomic import Atomic
from std.collections import Array, List
from std.collections.string.string_span import _get_kgen_string
from std.memory import ArcPointer, MutPointer, Pointer
from std.sys import align_of, size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    AsyncPipe,
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    UnixStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.spi import (
    AsyncRead,
    AsyncWrite,
    Io,
    MemStream,
    Proactor,
    Runtime,
    SimProactor,
    StreamHandle,
    read_exact,
    with_default_runtime,
    write_all,
)
from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    KeylogCallbackFn,
    MaybeTlsStream,
    OcspResponse,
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
    TlsErrorContext,
    TlsIncoming,
    TlsListener,
    TlsListenerHandle,
    TlsProtocolPreset,
    TlsReloadHandle,
    TlsServerConfig,
    TlsStream,
    TlsVerifyMode,
    TlsVersion,
)
from perno_tls._compat import rebind_var
from perno_tls.backend import SslHandle
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.error import (
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_HOSTNAME_MISMATCH,
)
from perno_tls.spi import (
    AsyncReadWith,
    AsyncWriteWith,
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
    sample_ocsp_der,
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


# ===-----------------------------------------------------------------------===#
# P1-10: Server-Side `alpn_required=True` Enforcement (incl. No-ALPN Clients)
# ===-----------------------------------------------------------------------===#


def test_server_alpn_required_rejects_missing_and_accepts_matching() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var alt_pair = CertKeyPair.from_pem_bytes(
            ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
        )
        var sni_entries = List[SniEntry]()
        # Per-SNI override: api.perno.test allows omitting ALPN despite server default
        sni_entries.append(
            SniEntry(
                "api.perno.test",
                alt_pair^,
                alpn_required=Optional(False),
            )
        )

        var srv_alpn = List[String]()
        srv_alpn.append(String("h2"))
        var srv_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            ),
            sni_entries=sni_entries^,
            tls_config=TlsConfig(
                alpn_protocols=srv_alpn^,
                alpn_required=True,
            ),
        )
        var acceptor = TlsAcceptor(srv_cfg^)
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        var cli_no_alpn = _make_connector(alpn="")
        var cli_wrong_alpn = _make_connector(alpn="http/1.1")
        var cli_match_alpn = _make_connector(alpn="h2")

        with listener^.closing(io) as l:
            var lptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()

            # 1) Client omits ALPN extension -> server MUST reject with ALPN_MISMATCH
            var srv_err_no_alpn = TlsError.OK
            var srv_ctx_no_alpn = TlsErrorContext()
            var err1_ptr = Pointer(to=srv_err_no_alpn).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var ctx1_ptr = Pointer(to=srv_ctx_no_alpn).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _srv_expect_no_alpn(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TlsListener, MutUntrackedOrigin],
                        MutPointer[TlsError, MutUntrackedOrigin],
                        MutPointer[TlsErrorContext, MutUntrackedOrigin],
                    ],
                ) raises:
                    try:
                        var s = arg[0][].accept(io2, err_ctx=Optional(arg[2]))
                        s^.abort(io2)
                    except err:
                        arg[1][] = err

                grp[].spawn(
                    io,
                    (lptr, err1_ptr, ctx1_ptr),
                    _srv_expect_no_alpn,
                    usable_stack_bytes=262144,
                )
                try:
                    var c = cli_no_alpn.connect_addr(io, addr, "localhost")
                    var b = Array[UInt8, 4](fill=UInt8(0))
                    try:
                        _ = c.read(io, Span(b))
                    except:
                        pass
                    c^.abort(io)
                except:
                    pass
            assert_equal(srv_err_no_alpn, TlsError.ALPN_MISMATCH)
            assert_equal(srv_ctx_no_alpn.err, TlsError.ALPN_MISMATCH)

            # 2) Client sends mismatched ALPN ("http/1.1") -> server rejects with ALPN_MISMATCH
            var srv_err_mismatch = TlsError.OK
            var err2_ptr = Pointer(to=srv_err_mismatch).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _srv_expect_mismatch(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TlsListener, MutUntrackedOrigin],
                        MutPointer[TlsError, MutUntrackedOrigin],
                    ],
                ) raises:
                    try:
                        var s = arg[0][].accept(io2)
                        s^.abort(io2)
                    except err:
                        arg[1][] = err

                grp[].spawn(
                    io,
                    (lptr, err2_ptr),
                    _srv_expect_mismatch,
                    usable_stack_bytes=262144,
                )
                var cli_failed = False
                try:
                    var c = cli_wrong_alpn.connect_addr(io, addr, "localhost")
                    c^.abort(io)
                except:
                    cli_failed = True
                assert_true(cli_failed)
            assert_equal(srv_err_mismatch, TlsError.ALPN_MISMATCH)

            # 3) Client sends matching ALPN ("h2") -> succeeds on both sides
            with io.scope() as grp:

                def _srv_echo_h2(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var s = lp[].accept(io2)
                    with s^.closing(io2) as g:
                        guard case .some(alpn_s) = g.selected_alpn() else:
                            raise Error("expected server ALPN h2")
                        assert_equal(String(alpn_s), "h2")
                        var buf = Array[UInt8, 4](fill=UInt8(0))
                        read_exact(g[], io2, Span(buf))
                        g.write_all(io2, Span(buf))

                grp[].spawn(io, lptr, _srv_echo_h2, usable_stack_bytes=262144)
                var c = cli_match_alpn.connect_addr(io, addr, "localhost")
                with c^.closing(io) as cg:
                    guard case .some(alpn_c) = cg.selected_alpn() else:
                        raise Error("expected client ALPN h2")
                    assert_equal(String(alpn_c), "h2")
                    cg.write_all(io, Bytes.from_static("ping").as_span())
                    var out = Array[UInt8, 4](fill=UInt8(0))
                    read_exact(cg[], io, Span(out))
                    assert_equal(String(unsafe_from_utf8=Span(out)), "ping")

            # 4) Per-SNI override (`api.perno.test`, `alpn_required=False`): no-ALPN client succeeds
            with io.scope() as grp:

                def _srv_echo_sni_opt(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var s = lp[].accept(io2)
                    with s^.closing(io2) as g:
                        assert_true(g.selected_alpn() is None)
                        var buf = Array[UInt8, 2](fill=UInt8(0))
                        read_exact(g[], io2, Span(buf))
                        g.write_all(io2, Span(buf))

                grp[].spawn(
                    io, lptr, _srv_echo_sni_opt, usable_stack_bytes=262144
                )
                var c = cli_no_alpn.connect_addr(io, addr, "api.perno.test")
                with c^.closing(io) as cg:
                    assert_true(cg.selected_alpn() is None)
                    cg.write_all(io, Bytes.from_static("ok").as_span())
                    var out = Array[UInt8, 2](fill=UInt8(0))
                    read_exact(cg[], io, Span(out))
                    assert_equal(String(unsafe_from_utf8=Span(out)), "ok")

        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# P1-12: Handshake `err_ctx` Capture on `TlsConnector` & `TlsAcceptor`
# ===-----------------------------------------------------------------------===#


def test_handshake_err_ctx_capture_connector_and_acceptor() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var s_chain = server_chain_pem()
        var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
        var connector = _make_connector(alpn="h2")
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var lptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()

            # 1) Client hostname mismatch: captures X509_V_ERR_HOSTNAME_MISMATCH + ossl_reason
            with io.scope() as grp:

                def _srv_ignore(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    try:
                        var s = lp[].accept(io2)
                        s^.abort(io2)
                    except:
                        pass

                grp[].spawn(io, lptr, _srv_ignore, usable_stack_bytes=262144)
                var cli_ctx = TlsErrorContext()
                var cli_err = TlsError.OK
                try:
                    var c = connector.connect_addr(
                        io,
                        addr,
                        "wrong-host.invalid",
                        err_ctx=Pointer(to=cli_ctx),
                    )
                    c^.abort(io)
                except err:
                    cli_err = err
                assert_equal(cli_err, TlsError.HOSTNAME_MISMATCH)
                assert_equal(cli_ctx.err, TlsError.HOSTNAME_MISMATCH)
                assert_equal(cli_ctx.verify_code, X509_V_ERR_HOSTNAME_MISMATCH)
                assert_equal(
                    cli_ctx.last_error().verify_code,
                    X509_V_ERR_HOSTNAME_MISMATCH,
                )
                assert_true(cli_ctx.ossl_err != UInt64(0))
                assert_true(cli_ctx.ossl_reason.byte_length() > 0)

            # 2) Happy path with `err_ctx` supplied leaves `err_ctx.err == TlsError.OK`
            with io.scope() as grp:

                def _srv_ok(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var s_ctx = TlsErrorContext()
                    var s = lp[].accept(io2, err_ctx=Pointer(to=s_ctx))
                    assert_equal(s_ctx.err, TlsError.OK)
                    s^.close(io2)

                grp[].spawn(io, lptr, _srv_ok, usable_stack_bytes=262144)
                var ok_ctx = TlsErrorContext()
                var c = connector.connect_addr(
                    io, addr, "localhost", err_ctx=Pointer(to=ok_ctx)
                )
                assert_equal(ok_ctx.err, TlsError.OK)
                c^.close(io)

        # 3) Expired certificate: captures X509_V_ERR_CERT_HAS_EXPIRED (10)
        _set_sim_proactor_wall_secs(io, EXPIRED_NOT_AFTER_SECS + 10_000)
        var exp_acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    EXPIRED_CERT_PEM.as_bytes(), EXPIRED_KEY_PEM.as_bytes()
                )
            )
        )
        var exp_l = TlsListener.bind(io, SockAddr.loopback(0), exp_acc.copy())
        var exp_addr = exp_l.local_addr()
        with exp_l^.closing(io) as el:
            var elptr = el._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv_exp(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    try:
                        var s = lp[].accept(io2)
                        s^.abort(io2)
                    except:
                        pass

                grp[].spawn(io, elptr, _srv_exp, usable_stack_bytes=262144)
                var exp_ctx = TlsErrorContext()
                var exp_err = TlsError.OK
                try:
                    var c = connector.connect_addr(
                        io,
                        exp_addr,
                        "expired.example.com",
                        err_ctx=Pointer(to=exp_ctx),
                    )
                    c^.abort(io)
                except err:
                    exp_err = err
                assert_equal(exp_err, TlsError.EXPIRED_CERT)
                assert_equal(exp_ctx.err, TlsError.EXPIRED_CERT)
                assert_equal(exp_ctx.verify_code, X509_V_ERR_CERT_HAS_EXPIRED)
                assert_true(exp_ctx.ossl_err != UInt64(0))
                assert_true(exp_ctx.ossl_reason.byte_length() > 0)

        # 4) Server-side mTLS `REQUIRED` missing client cert: captures `NO_PEER_CERT` + `ossl_reason`
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var ca_store = RootCertStore.empty()
        _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var mtls_acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
                ),
                client_auth=ClientAuthMode.REQUIRED,
                client_ca_store=Optional(ca_store^),
            )
        )
        var mtls_l = TlsListener.bind(io, SockAddr.loopback(0), mtls_acc.copy())
        var mtls_addr = mtls_l.local_addr()
        with mtls_l^.closing(io) as ml:
            var mlptr = ml._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var srv_mtls_err = TlsError.OK
            var srv_mtls_ctx = TlsErrorContext()
            var err_p = Pointer(to=srv_mtls_err).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var ctx_p = Pointer(to=srv_mtls_ctx).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _srv_mtls(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TlsListener, MutUntrackedOrigin],
                        MutPointer[TlsError, MutUntrackedOrigin],
                        MutPointer[TlsErrorContext, MutUntrackedOrigin],
                    ],
                ) raises:
                    var inc, _ = arg[0][].accept_incoming(io2)
                    try:
                        var s = inc^.handshake(io2, err_ctx=Optional(arg[2]))
                        s^.abort(io2)
                    except err:
                        arg[1][] = err

                grp[].spawn(
                    io,
                    (mlptr, err_p, ctx_p),
                    _srv_mtls,
                    usable_stack_bytes=262144,
                )
                try:
                    var c = connector.connect_addr(io, mtls_addr, "localhost")
                    var b = Array[UInt8, 4](fill=UInt8(0))
                    try:
                        _ = c.read(io, Span(b))
                    except:
                        pass
                    c^.abort(io)
                except:
                    pass
            assert_true(
                srv_mtls_err == TlsError.NO_PEER_CERT
                or srv_mtls_err == TlsError.HANDSHAKE_FAILED
            )
            assert_equal(srv_mtls_ctx.err, srv_mtls_err)
            assert_true(srv_mtls_ctx.ossl_err != UInt64(0))
            assert_true(srv_mtls_ctx.ossl_reason.byte_length() > 0)

        # 5) Server-side `strict_sni=True` unrecognized SNI: captures `SNI_UNRECOGNIZED` + `ossl_reason`
        var strict_acc = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
                ),
                strict_sni=True,
            )
        )
        var strict_l = TlsListener.bind(
            io, SockAddr.loopback(0), strict_acc.copy()
        )
        var strict_addr = strict_l.local_addr()
        with strict_l^.closing(io) as sl:
            var slptr = sl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var srv_sni_err = TlsError.OK
            var srv_sni_ctx = TlsErrorContext()
            var serr_p = Pointer(to=srv_sni_err).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var sctx_p = Pointer(to=srv_sni_ctx).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _srv_sni(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TlsListener, MutUntrackedOrigin],
                        MutPointer[TlsError, MutUntrackedOrigin],
                        MutPointer[TlsErrorContext, MutUntrackedOrigin],
                    ],
                ) raises:
                    var inc, _ = arg[0][].accept_incoming(io2)
                    try:
                        var s = inc^.handshake(io2, err_ctx=Optional(arg[2]))
                        s^.abort(io2)
                    except err:
                        arg[1][] = err

                grp[].spawn(
                    io,
                    (slptr, serr_p, sctx_p),
                    _srv_sni,
                    usable_stack_bytes=262144,
                )
                var cli_sni_err = TlsError.OK
                var cli_sni_ctx = TlsErrorContext()
                try:
                    var c = connector.connect_addr(
                        io,
                        strict_addr,
                        "unknown.example.test",
                        err_ctx=Pointer(to=cli_sni_ctx),
                    )
                    c^.abort(io)
                except err:
                    cli_sni_err = err
                assert_equal(cli_sni_err, TlsError.SNI_UNRECOGNIZED)
                assert_equal(cli_sni_ctx.err, TlsError.SNI_UNRECOGNIZED)
                assert_true(cli_sni_ctx.ossl_err != UInt64(0))
                assert_true(cli_sni_ctx.ossl_reason.byte_length() > 0)
            assert_true(
                srv_sni_err == TlsError.SNI_UNRECOGNIZED
                or srv_sni_err == TlsError.HANDSHAKE_FAILED
            )
            assert_equal(srv_sni_ctx.err, srv_sni_err)
            assert_true(srv_sni_ctx.ossl_err != UInt64(0))
            assert_true(srv_sni_ctx.ossl_reason.byte_length() > 0)

        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


# ===-----------------------------------------------------------------------===#
# P1-11: Non-`TcpStream` (`UnixStream`, `AsyncPipe`, Custom `AsyncReadWith`)
# ===-----------------------------------------------------------------------===#


struct _CustomCtrlStream(
    AsyncRead, AsyncReadWith, AsyncWrite, AsyncWriteWith, Movable
):
    var read_with_calls: Int
    var write_with_calls: Int
    var saw_timeout: Bool
    var saw_stop: Bool

    def __init__(out self):
        self.read_with_calls = 0
        self.write_with_calls = 0
        self.saw_timeout = False
        self.saw_stop = False

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        raise IoError.NOT_SUPPORTED

    def read_with[
        I: Io
    ](
        mut self,
        mut io: I,
        buf: Span[mut=True, UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        self.read_with_calls += 1
        if timeout:
            self.saw_timeout = True
        if stop_token.stop_possible():
            self.saw_stop = True
        if stop_token.stop_requested():
            raise IoError.STOPPED
        if timeout:
            raise IoError.TIMED_OUT
        return 0

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        _ = data
        raise IoError.NOT_SUPPORTED

    def write_with[
        I: Io
    ](
        mut self,
        mut io: I,
        data: Span[UInt8, _],
        timeout: Optional[Duration] = None,
        stop_token: StopToken = StopToken(),
    ) raises IoError -> Int:
        self.write_with_calls += 1
        if timeout:
            self.saw_timeout = True
        if stop_token.stop_possible():
            self.saw_stop = True
        if stop_token.stop_requested():
            raise IoError.STOPPED
        return len(data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


def test_non_tcp_unix_pipe_and_custom_timeout_stop() raises:
    def _live_non_tcp[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            var s_chain = server_chain_pem()
            var acceptor = _make_acceptor(s_chain, SERVER_KEY_PEM)
            var connector = _make_connector(alpn="h2")

            # 1) `TlsStream[UnixStream]`: handshake, echo, read_with(timeout), read_with(stop_token)
            var u_srv, u_cli = UnixStream.pair(io)
            var stop_src = StopSource()
            var stop_tok = stop_src.token()
            var stop_ptr = Pointer(to=stop_src).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            var acc_copy = acceptor.copy()

            with io.scope() as grp:

                def _unix_srv(
                    mut io2: FiberIo[P],
                    var arg: Tuple[UnixStream, TlsAcceptor],
                ) raises:
                    var (us, acc) = arg^
                    var s = acc.accept(io2, us^)
                    with s^.closing(io2) as g:
                        var buf = Array[UInt8, 4](fill=UInt8(0))
                        read_exact(g[], io2, Span(buf))
                        g.write_all(io2, Span(buf))
                        # Hold open so client's timed read and stopped read actually wait
                        io2.sleep(Duration.ms(120))

                grp[].spawn(
                    io,
                    (u_srv^, acc_copy^),
                    _unix_srv,
                    usable_stack_bytes=262144,
                )

                var tls_u = connector.connect(io, u_cli^, "localhost")
                with tls_u^.closing(io) as cg:
                    cg.write_all(io, Bytes.from_static("unix").as_span())
                    var out = Array[UInt8, 4](fill=UInt8(0))
                    read_exact(cg[], io, Span(out))
                    assert_equal(String(unsafe_from_utf8=Span(out)), "unix")

                    # Timeout on idle UnixStream TLS peer -> TIMED_OUT
                    var got_timeout = False
                    try:
                        _ = cg.read_with(
                            io, Span(out), timeout=Optional(Duration.ms(25))
                        )
                    except err:
                        got_timeout = err == IoError.TIMED_OUT
                    assert_true(got_timeout)

                    # Cooperative StopToken cancellation while blocked in UnixStream read_with -> STOPPED
                    with io.scope() as sgrp:

                        def _stopper(
                            mut io3: FiberIo[P],
                            var sp: MutPointer[StopSource, MutUntrackedOrigin],
                        ) raises:
                            io3.sleep(Duration.ms(20))
                            _ = sp[].request_stop(io3.worker())

                        sgrp[].spawn(io, stop_ptr, _stopper)
                        var got_stop = False
                        try:
                            _ = cg.read_with(
                                io,
                                Span(out),
                                timeout=Optional(Duration.secs(5)),
                                stop_token=stop_tok,
                            )
                        except err:
                            got_stop = err == IoError.STOPPED
                        assert_true(got_stop)
            _ = stop_src^

            # 2) `MaybeTlsStream[UnixStream]` plain mode: timeout, stop_token, and write_chain_with
            var mu_a, mu_b = UnixStream.pair(io)
            var m_plain = MaybeTlsStream[UnixStream].plain(mu_a^)
            with m_plain^.closing(io) as mp:
                var mbuf = Array[UInt8, 8](fill=UInt8(0))
                var mu_to = False
                try:
                    _ = mp.read_with(
                        io, Span(mbuf), timeout=Optional(Duration.ms(20))
                    )
                except err:
                    mu_to = err == IoError.TIMED_OUT
                assert_true(mu_to)

                var mstop = StopSource()
                var mtok = mstop.token()
                var msp = Pointer(to=mstop).unsafe_origin_cast[
                    MutUntrackedOrigin
                ]()
                with io.scope() as sgrp:

                    def _mstopper(
                        mut io3: FiberIo[P],
                        var sp: MutPointer[StopSource, MutUntrackedOrigin],
                    ) raises:
                        io3.sleep(Duration.ms(15))
                        _ = sp[].request_stop(io3.worker())

                    sgrp[].spawn(io, msp, _mstopper)
                    var mu_stop = False
                    try:
                        _ = mp.read_with(
                            io,
                            Span(mbuf),
                            timeout=Optional(Duration.secs(5)),
                            stop_token=mtok,
                        )
                    except err:
                        mu_stop = err == IoError.STOPPED
                    assert_true(mu_stop)
                _ = mstop^

                var chain = BufChain()
                chain.push(Bytes.from_static("hi-"))
                chain.push(Bytes.from_static("unix"))
                var wn = mp.write_chain_with(
                    io, chain, timeout=Optional(Duration.secs(1))
                )
                assert_equal(wn, 7)
                read_exact(mu_b, io, Span(mbuf)[0:7])
                assert_equal(
                    String(unsafe_from_utf8=Span(mbuf)[0:7]), "hi-unix"
                )
            mu_b^.close(io)

            # 3) `MaybeTlsStream[AsyncPipe]`: timeout & stop_token on idle pipe
            var pr, pw = AsyncPipe.pair(io)
            var m_pipe = MaybeTlsStream[AsyncPipe].plain(pr^)
            with m_pipe^.closing(io) as pguard:
                var pbuf = Array[UInt8, 8](fill=UInt8(0))
                var pipe_to = False
                try:
                    _ = pguard.read_with(
                        io, Span(pbuf), timeout=Optional(Duration.ms(20))
                    )
                except err:
                    pipe_to = err == IoError.TIMED_OUT
                assert_true(pipe_to)

                var pstop = StopSource()
                var ptok = pstop.token()
                var psp = Pointer(to=pstop).unsafe_origin_cast[
                    MutUntrackedOrigin
                ]()
                with io.scope() as sgrp:

                    def _pstopper(
                        mut io3: FiberIo[P],
                        var sp: MutPointer[StopSource, MutUntrackedOrigin],
                    ) raises:
                        io3.sleep(Duration.ms(15))
                        _ = sp[].request_stop(io3.worker())

                    sgrp[].spawn(io, psp, _pstopper)
                    var pipe_stop = False
                    try:
                        _ = pguard.read_with(
                            io,
                            Span(pbuf),
                            timeout=Optional(Duration.secs(5)),
                            stop_token=ptok,
                        )
                    except err:
                        pipe_stop = err == IoError.STOPPED
                    assert_true(pipe_stop)
                _ = pstop^

                pw.write_all(io, "pipe")
                var got_n = pguard.read_with(
                    io, Span(pbuf)[0:4], timeout=Optional(Duration.secs(1))
                )
                assert_equal(got_n, 4)
                assert_equal(String(unsafe_from_utf8=Span(pbuf)[0:4]), "pipe")
            pw.close(io)

            # 4) Custom stream implementing `AsyncReadWith & AsyncWriteWith`
            var custom = MaybeTlsStream[_CustomCtrlStream].plain(
                _CustomCtrlStream()
            )
            var cbuf = Array[UInt8, 4](fill=UInt8(0))
            var csrc = StopSource()
            var ctok = csrc.token()
            var custom_to = False
            try:
                _ = custom.read_with(
                    io,
                    Span(cbuf),
                    timeout=Optional(Duration.ms(10)),
                    stop_token=ctok,
                )
            except err:
                custom_to = err == IoError.TIMED_OUT
            assert_true(custom_to)
            var cw = custom.write_with(
                io,
                Bytes.from_static("ab").as_span(),
                timeout=Optional(Duration.ms(10)),
                stop_token=ctok,
            )
            assert_equal(cw, 2)
            custom^.abort(io)

            return True

        return rt.run_fiber(_entry)

    assert_true(
        with_default_runtime[Bool, _live_non_tcp](RuntimeConfig(num_p_shards=1))
    )


# ===-----------------------------------------------------------------------===#
# P1-14: `release_buffers=True` & `keylog_cb` (TLS 1.3, TLS 1.2, & Reload)
# ===-----------------------------------------------------------------------===#

comptime _KEYLOG_ZERO: UInt64 = 0


@inline(.never)
def _test_keylog_tls13_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_test_keylog_tls13_cnt"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_KEYLOG_ZERO,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _test_keylog_tls12_slot() -> MutPointer[Atomic[UInt64], MutUntrackedOrigin]:
    var raw = Pointer[UInt64, MutUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_test_keylog_tls12_cnt"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[UInt64, MutUntrackedOrigin]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_KEYLOG_ZERO,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


def _test_keylog_cb(line: StringSpan):
    if "TRAFFIC_SECRET" in line:
        _ = _test_keylog_tls13_slot()[].fetch_add[ordering=.relaxed](UInt64(1))
    elif "CLIENT_RANDOM" in line:
        _ = _test_keylog_tls12_slot()[].fetch_add[ordering=.relaxed](UInt64(1))


def test_release_buffers_and_keylog_cb_live_and_reload() raises:
    _test_keylog_tls13_slot()[].store[ordering=.release](UInt64(0))
    _test_keylog_tls12_slot()[].store[ordering=.release](UInt64(0))

    def _live_rb_keylog[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
        def _entry(mut io: FiberIo[P]) raises -> Bool:
            var s_chain = server_chain_pem()
            var srv_pair = CertKeyPair.from_pem_bytes(
                s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
            var alt_pair = CertKeyPair.from_pem_bytes(
                ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
            )
            var acceptor = TlsAcceptor(
                TlsServerConfig(
                    srv_pair.copy(),
                    tls_config=TlsConfig(
                        release_buffers=True,
                        keylog_cb=Optional[KeylogCallbackFn](_test_keylog_cb),
                    ),
                )
            )

            var roots13 = RootCertStore.empty()
            _ = roots13.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var cli13 = TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots13^),
                    tls_config=TlsConfig(
                        preset=TlsProtocolPreset.TLS_1_3_ONLY,
                        release_buffers=True,
                        keylog_cb=Optional[KeylogCallbackFn](_test_keylog_cb),
                    ),
                )
            )

            var roots12 = RootCertStore.empty()
            _ = roots12.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var cli12 = TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots12^),
                    tls_config=TlsConfig(
                        min_version=Optional(TlsVersion.TLS_1_2),
                        max_version=Optional(TlsVersion.TLS_1_2),
                        release_buffers=True,
                        keylog_cb=Optional[KeylogCallbackFn](_test_keylog_cb),
                    ),
                )
            )

            var listener = TlsListener.bind(
                io, SockAddr.loopback(0), acceptor.copy()
            )
            var addr = listener.local_addr()

            with listener^.closing(io) as l:
                var lptr = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()

                # 1) TLS 1.3 handshake + split duplex echo with release_buffers=True & keylog_cb
                with io.scope() as grp:

                    def _srv_13(
                        mut io2: FiberIo[P],
                        var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                    ) raises:
                        var s = lp[].accept(io2)
                        var rh, wh = s^.into_split(io2)
                        with rh^.closing(io2) as r, wh^.closing(io2) as w:
                            var buf = List[UInt8]()
                            buf.resize(24_000, UInt8(0))
                            read_exact(r[], io2, Span(buf))
                            w.write_all(io2, Span(buf))

                    grp[].spawn(io, lptr, _srv_13, usable_stack_bytes=262144)
                    var c = cli13.connect_addr(io, addr, "localhost")
                    with c^.closing(io) as cg:
                        var payload = List[UInt8]()
                        payload.resize(24_000, UInt8(0x5A))
                        cg.write_all(io, Span(payload))
                        var resp = List[UInt8]()
                        resp.resize(24_000, UInt8(0))
                        read_exact(cg[], io, Span(resp))
                        assert_equal(resp[0], UInt8(0x5A))
                        assert_equal(resp[23_999], UInt8(0x5A))

                var cnt13_before = _test_keylog_tls13_slot()[].load[
                    ordering=.acquire
                ]()
                assert_true(cnt13_before >= UInt64(4))

                # 2) Reload acceptor (preserving keylog_cb & release_buffers=True) + rotate tickets
                var sni_entries = List[SniEntry]()
                sni_entries.append(SniEntry("api.perno.test", alt_pair^))
                acceptor.reload(
                    TlsServerConfig(
                        srv_pair.copy(),
                        sni_entries=sni_entries^,
                        tls_config=TlsConfig(
                            release_buffers=True,
                            keylog_cb=Optional[KeylogCallbackFn](
                                _test_keylog_cb
                            ),
                        ),
                    )
                )
                acceptor.rotate_ticket_keys_random()

                # 3) Post-reload TLS 1.3 + TLS 1.2 handshakes both invoke keylog_cb
                with io.scope() as grp:

                    def _srv_post_reload(
                        mut io2: FiberIo[P],
                        var lp: MutPointer[TlsListener, MutUntrackedOrigin],
                    ) raises:
                        for _ in range(2):
                            var s = lp[].accept(io2)
                            with s^.closing(io2) as g:
                                var b = Array[UInt8, 4](fill=UInt8(0))
                                read_exact(g[], io2, Span(b))
                                g.write_all(io2, Span(b))

                    grp[].spawn(
                        io, lptr, _srv_post_reload, usable_stack_bytes=262144
                    )

                    var c13 = cli13.connect_addr(io, addr, "api.perno.test")
                    with c13^.closing(io) as g13:
                        g13.write_all(io, Bytes.from_static("r13!").as_span())
                        var out = Array[UInt8, 4](fill=UInt8(0))
                        read_exact(g13[], io, Span(out))
                        assert_equal(String(unsafe_from_utf8=Span(out)), "r13!")

                    var c12 = cli12.connect_addr(io, addr, "localhost")
                    with c12^.closing(io) as g12:
                        assert_equal(
                            g12.protocol_version().or_else(TlsVersion.TLS_1_3),
                            TlsVersion.TLS_1_2,
                        )
                        g12.write_all(io, Bytes.from_static("r12!").as_span())
                        var out = Array[UInt8, 4](fill=UInt8(0))
                        read_exact(g12[], io, Span(out))
                        assert_equal(String(unsafe_from_utf8=Span(out)), "r12!")

                var cnt13_after = _test_keylog_tls13_slot()[].load[
                    ordering=.acquire
                ]()
                var cnt12_after = _test_keylog_tls12_slot()[].load[
                    ordering=.acquire
                ]()
                assert_true(cnt13_after > cnt13_before)
                assert_true(cnt12_after >= UInt64(2))

            return True

        return rt.run_fiber(_entry)

    assert_true(
        with_default_runtime[Bool, _live_rb_keylog](
            RuntimeConfig(num_p_shards=1)
        )
    )


struct _ShutdownAfterFirstFlushTransport(AsyncRead, AsyncWrite, Movable):
    """Test transport wrapping `TcpStream` that calls `SSL_shutdown(ssl)`
    after the first `write` > 0 once armed, forcing OpenSSL `SSL_write` to
    return a real `SSL_ERROR_SSL` *after* a `WANT_WRITE` flush succeeded.
    """

    var inner: Optional[TcpStream]
    var writes_seen: Int
    var armed_be: Optional[OpenSsl3Backend]
    var armed_ssl: Optional[SslHandle]

    def __init__(out self, var inner: TcpStream):
        self.inner = Optional(inner^)
        self.writes_seen = 0
        self.armed_be = None
        self.armed_ssl = None

    def arm(mut self, be: OpenSsl3Backend, ssl: SslHandle):
        self.writes_seen = 0
        self.armed_be = Optional(be.copy())
        self.armed_ssl = Optional(ssl)

    def close_inner[I: Io](mut self, mut io: I):
        var opt = Optional[TcpStream](None)
        swap(self.inner, opt)
        if case .some(var sock) = opt^:
            try:
                sock^.close(io)
            except:
                pass

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        if case .some(ref s) = self.inner:
            return s.read(io, buf)
        raise IoError.BADF

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        var n: Int
        if case .some(ref s) = self.inner:
            n = s.write(io, data)
        else:
            raise IoError.BADF
        if n > 0:
            self.writes_seen += 1
            if self.writes_seen == 1:
                if case .some(ref be) = self.armed_be:
                    if case .some(ssl) = self.armed_ssl:
                        _ = be.lib().ssl_shutdown(ssl)
                        _ = be.lib().drain_errors()
        return n

    def flush[I: Io](mut self, mut io: I) raises IoError:
        if case .some(ref s) = self.inner:
            s.flush(io)

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        if case .some(ref s) = self.inner:
            s.shutdown_write(io)


def test_p2_zero_alloc_accessors_stats_ocsp_and_shard_local_reuse() raises:
    """P2-1a + P2-16a: verifies zero-alloc accessors on streams/handles/MaybeTls/split halves,
    opt-in `TlsRuntimeStats` wiring, client OCSP stapling, and `with_shard_local_cache` ctx reuse.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 20_000)
        var be = OpenSsl3Backend()
        var pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(),
            SERVER_KEY_PEM.as_bytes(),
            Optional(be.copy()),
        )
        var roots = RootCertStore.empty(Optional(be.copy()))
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var staple = sample_ocsp_der()

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                pair^,
                ocsp_response=Optional(
                    OcspResponse.from_der_bytes(Span(staple))
                ),
                enable_tickets=True,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=["h2"],
                    enable_stats=True,
                ),
            ),
            backend=Optional(be.copy()),
        )
        var connector = TlsConnector(
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(roots.copy()),
                session_cache=SessionCacheConfig(
                    max_entries=16,
                    ttl=Duration.secs(120),
                    mode=SessionCacheMode.SHARED,
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=["h2"],
                    enable_stats=True,
                ),
                request_ocsp_staple=True,
            ),
            backend=Optional(be.copy()),
        )
        var shard_conn = connector.with_shard_local_cache()
        # P2-1a: with_shard_local_cache reuses the prewarmed SSL_CTX* (no CA re-parse!)
        assert_equal(
            Int(connector._box[].ctx_guard.ssl_ctx()),
            Int(shard_conn._box[].ctx_guard.ssl_ctx()),
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()
        with listener^.closing(io) as l:
            var lptr = l._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUnsafeUntrackedOrigin],
                ) raises:
                    for _ in range(2):
                        var s = lp[].accept(io2)
                        with s^.closing(io2) as g:
                            assert_true(Bool(g.cipher_name()))
                            assert_false(g.peer_verified())
                            if case .some(vn) = g.protocol_version_name():
                                assert_equal(vn, "TLSv1.3")
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            var n = g.read(io2, Span(buf))
                            if n > 0:
                                g.write_all(io2, Span(buf)[0:n])

                grp[].spawn(io, lptr, _srv, usable_stack_bytes=262144)

                # Connection 1 via shard_conn (populates shard-local cache ONLY, not parent)
                var c1 = shard_conn.connect_addr(io, addr, "localhost")
                var m1 = MaybeTlsStream[TcpStream].tls(c1^)
                with m1^.closing(io) as g1:
                    assert_true(Bool(g1.cipher_name()))
                    assert_true(g1.peer_verified())
                    if case .some(vn) = g1.protocol_version_name():
                        assert_equal(vn, "TLSv1.3")
                    guard case .some(
                        ocsp_b
                    ) = g1.peer_ocsp_response_bytes() else:
                        raise Error("expected peer OCSP staple bytes on client")
                    assert_equal(len(ocsp_b), len(staple))
                    guard case .some(ocsp_r) = g1.peer_ocsp_response() else:
                        raise Error("expected peer OcspResponse on client")
                    assert_equal(ocsp_r.len(), len(staple))
                    g1.write_all(io, Bytes.from_static("ping1").as_span())
                    var rx = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(g1[], io, Span(rx)[0:5])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx)[0:5]), "ping1"
                    )

                assert_equal(shard_conn.cache_len(), 1)
                assert_equal(connector.cache_len(), 0)

                # Connection 2 via shard_conn resumes from shard-local cache & checks split halves
                var c2 = shard_conn.connect_addr(io, addr, "localhost")
                var rh, wh = c2^.into_split(io)
                with rh^.closing(io) as r:
                    with wh^.closing(io) as w:
                        assert_true(r.is_resumed())
                        assert_true(Bool(r.cipher_name()))
                        assert_true(Bool(w.cipher_name()))
                        assert_true(r.peer_verified())
                        assert_true(w.peer_verified())
                        if case .some(vn) = r.protocol_version_name():
                            assert_equal(vn, "TLSv1.3")
                        w.write_all(io, Bytes.from_static("ping2").as_span())
                        var rx = Array[UInt8, 8](fill=UInt8(0))
                        read_exact(r[], io, Span(rx)[0:5])
                        assert_equal(
                            String(unsafe_from_utf8=Span(rx)[0:5]), "ping2"
                        )

        var srv_st = acceptor.stats()
        var cli_st = shard_conn.stats()
        assert_equal(srv_st.handshakes_completed, UInt64(2))
        assert_equal(srv_st.active_sessions, UInt64(0))
        assert_equal(srv_st.bytes_encrypted, UInt64(10))
        assert_equal(srv_st.bytes_decrypted, UInt64(10))
        assert_equal(cli_st.handshakes_completed, UInt64(2))
        assert_equal(cli_st.handshakes_resumed, UInt64(1))
        assert_equal(cli_st.active_sessions, UInt64(0))
        assert_equal(cli_st.bytes_encrypted, UInt64(10))
        assert_equal(cli_st.bytes_decrypted, UInt64(10))

        # Verify handshake failure counter increments on bad hostname
        var bad_conn_failed = False
        try:
            var l2 = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
            var a2 = l2.local_addr()
            with l2^.closing(io) as lg2:
                var lp2 = lg2._ptr.unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                with io.scope() as grp2:

                    def _srv_fail(
                        mut io2: FiberIo[SimProactor],
                        var lp: MutPointer[
                            TlsListener, MutUnsafeUntrackedOrigin
                        ],
                    ):
                        try:
                            var s = lp[].accept(io2)
                            s^.abort(io2)
                        except:
                            pass

                    grp2[].spawn(io, lp2, _srv_fail, usable_stack_bytes=262144)
                    var bad = shard_conn.connect_addr(
                        io, a2, "wrong-host.example.com"
                    )
                    bad^.abort(io)
        except:
            bad_conn_failed = True
        assert_true(bad_conn_failed)
        assert_true(shard_conn.stats().handshakes_failed >= UInt64(1))
        assert_equal(shard_conn.stats().active_sessions, UInt64(0))

        # Disabled stats stay zero
        var quiet_conn = TlsConnector(
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(roots^),
                tls_config=TlsConfig(enable_stats=False),
            ),
            backend=Optional(be.copy()),
        )
        assert_equal(quiet_conn.stats().handshakes_completed, UInt64(0))
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_p2_ssl_write_poison_after_want_write_and_probe_idle_fragmented() raises:
    """P2-10 regressions:
    1. `SSL_write` error after a `WANT_WRITE` partial flush poisons `TlsStream`.
    2. `probe_idle_healthy` survives >16 post-handshake TLS 1.3 control records and stays healthy.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 20_000)
        var be = OpenSsl3Backend()
        var pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(),
            SERVER_KEY_PEM.as_bytes(),
            Optional(be.copy()),
        )
        var roots = RootCertStore.empty(Optional(be.copy()))
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                pair^,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    bio_buf_size=TlsConfig.MIN_BIO_BUF_SIZE,
                ),
            ),
            backend=Optional(be.copy()),
        )
        var connector = TlsConnector(
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    bio_buf_size=TlsConfig.MIN_BIO_BUF_SIZE,
                ),
            ),
            backend=Optional(be.copy()),
        )

        # 1) SSL_write error after WANT_WRITE partial flush must poison TlsStream
        var l1 = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var a1 = l1.local_addr()
        with l1^.closing(io) as lg1:
            var lp1 = lg1._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            with io.scope() as grp:

                def _srv_sink(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUnsafeUntrackedOrigin],
                ):
                    try:
                        var s = lp[].accept(io2)
                        with s^.closing(io2) as g:
                            var buf = Array[UInt8, 4096](fill=UInt8(0))
                            while True:
                                var n = g.read(io2, Span(buf))
                                if n == 0:
                                    break
                    except:
                        pass

                grp[].spawn(io, lp1, _srv_sink, usable_stack_bytes=262144)

                var raw_tcp = TcpStream.connect(io, a1)
                var wrapped = _ShutdownAfterFirstFlushTransport(raw_tcp^)
                var c = connector.connect(io, wrapped^, "localhost", a1.port())
                # Pre-fill wbio to ~18428 / 18432 B (leaving < 23 B, smaller than even
                # a 1-byte TLS 1.3 record) so `net_pending() < bio_buf_size` yet the
                # next `write_plaintext` is guaranteed to return `WANT_WRITE`, flush
                # wbio (tripping `armed_session[].write_shutdown = True` after flush > 0),
                # and then error on the retry `SSL_write`.
                var seed1 = List[UInt8](length=16_384, fill=UInt8(0x41))
                var s1 = c.session.write_plaintext(Span(seed1))
                var seed2 = List[UInt8](length=2_000, fill=UInt8(0x42))
                var s2 = c.session.write_plaintext(Span(seed2))
                var pending_before = c.session.net_pending()
                c.stream.arm(be, c.session.ssl)

                var big = List[UInt8](length=1_024, fill=UInt8(0x5A))
                var got_err = False
                try:
                    _ = c.write(io, Span(big))
                except:
                    got_err = True
                var writes_seen = c.stream.writes_seen
                var is_poisoned = c.is_poisoned()
                c.stream.close_inner(io)
                c^.abort(io)

                assert_true(s1.is_bytes())
                assert_true(s2.is_bytes())
                assert_true(
                    pending_before > 0
                    and pending_before < TlsConfig.MIN_BIO_BUF_SIZE
                )
                assert_true(got_err)
                assert_true(writes_seen >= 1)
                assert_true(
                    is_poisoned,
                    "TlsStream must be poisoned after WANT_WRITE flush + error",
                )

        # 2) probe_idle_healthy across >16 TLS 1.3 post-handshake KeyUpdate records
        var l2 = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var a2 = l2.local_addr()
        with l2^.closing(io) as lg2:
            var lp2 = lg2._ptr.unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            with io.scope() as grp:

                def _srv_ku(
                    mut io2: FiberIo[SimProactor],
                    var lp: MutPointer[TlsListener, MutUnsafeUntrackedOrigin],
                ) raises:
                    var s = lp[].accept(io2)
                    with s^.closing(io2) as g:
                        # Queue 20 distinct TLS 1.3 KeyUpdate control records (> old 16 cap)
                        for _ in range(20):
                            g.key_update(io2, request_peer_update=False)
                        var buf = Array[UInt8, 8](fill=UInt8(0))
                        read_exact(g[], io2, Span(buf)[0:4])
                        g.write_all(io2, Span(buf)[0:4])

                grp[].spawn(io, lp2, _srv_ku, usable_stack_bytes=262144)

                var c = connector.connect_addr(io, a2, "localhost")
                with c^.closing(io) as g:
                    # Yield briefly so SimProactor delivers all 20 KeyUpdate records
                    for _ in range(10):
                        io.io_sleep_ns(UInt64(1_000_000))
                    assert_true(
                        g.probe_idle_healthy(io),
                        (
                            "probe_idle_healthy must absorb >16 TLS 1.3 control"
                            " records"
                        ),
                    )
                    g.write_all(io, Bytes.from_static("ok64").as_span())
                    var rx = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(g[], io, Span(rx)[0:4])
                    assert_equal(String(unsafe_from_utf8=Span(rx)[0:4]), "ok64")

        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
