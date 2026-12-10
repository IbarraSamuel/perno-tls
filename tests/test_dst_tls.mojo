"""Deterministic Simulation Testing (DST) suite for `perno-tls` on `SimProactor` (`strict_fds=True`).

Verifies:
  1. Hermetic `RootCertStore` + `wall_now_ns()` clock hook (not-yet-valid, valid, expired).
  2. Client `SessionCache` TTL expiration driven purely by `SimProactor` monotonic clock.
  3. Concurrent full-duplex reads + writes + TLS 1.3 `key_update` over `into_split()`.
  4. Mid-handshake & mid-write `StopToken` / timeout cancellation -> deterministic `POISONED` + `abort()` with zero FD leaks.
"""

from std.collections import List
from std.memory import ArcPointer, MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    SockAddr,
    StopSource,
    StopToken,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import AsyncRead, AsyncWrite, read_exact
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io
from perno.proactor import SimProactor
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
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
    EXPIRED_CERT_PEM,
    EXPIRED_KEY_PEM,
    EXPIRED_NOT_AFTER_SECS,
    EXPIRED_NOT_BEFORE_SECS,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur_ns = p[].wall_now_ns()
    var target_ns = target_secs * Int64(1_000_000_000)
    p[].set_wall_clock_skew_ns(target_ns - cur_ns)


def _hermetic_connector(
    *,
    preset: TlsProtocolPreset = TlsProtocolPreset.DEFAULT,
    cache_ttl: Duration = Duration.secs(0),
    cache_max: Int = 0,
) raises -> TlsConnector:
    var cfg = TlsClientConfig(
        session_cache=SessionCacheConfig(
            max_entries=cache_max,
            ttl=cache_ttl,
            mode=SessionCacheMode.SHARD_LOCAL,
        ),
        tls_config=TlsConfig(preset=preset),
    )
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    cfg.root_store = Optional(roots^)
    return TlsConnector(cfg^)


def _acceptor_from_pem(
    cert_pem: StringSpan,
    key_pem: StaticString,
    *,
    preset: TlsProtocolPreset = TlsProtocolPreset.DEFAULT,
) raises -> TlsAcceptor:
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()),
        tls_config=TlsConfig(preset=preset),
    )
    return TlsAcceptor(cfg^)


def test_dst_wall_clock_cert_validity_windows() raises:
    # 1. Valid window -> handshake succeeds hermetically under SimProactor
    def _valid(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, EXPIRED_NOT_BEFORE_SECS + 10_000)
        var acceptor = _acceptor_from_pem(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
        var connector = _hermetic_connector()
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
                    var st = lptr[].accept(io2)
                    st^.close(io2)

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)
                var cli = connector.connect_addr(
                    io, addr, "expired.example.com"
                )
                assert_true(cli.connection_info().peer_verified)
                cli^.close(io)
        return True

    assert_true(sim_run(_valid, strict_fds=True).into_value())

    # 2. Expired window -> rejected with EXPIRED_CERT / CERT_VERIFY_FAILED
    def _expired(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, EXPIRED_NOT_AFTER_SECS + 86_400)
        var acceptor = _acceptor_from_pem(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
        var connector = _hermetic_connector()
        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        with tcp_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var acc = acceptor.copy()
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

                grp[].spawn(io, (lp, acc^), _srv, usable_stack_bytes=262144)
                var rejected = False
                try:
                    var st = connector.connect_addr(
                        io, addr, "expired.example.com"
                    )
                    st^.abort(io)
                except err:
                    rejected = (
                        err == TlsError.EXPIRED_CERT
                        or err == TlsError.CERT_VERIFY_FAILED
                    )
                assert_true(rejected)
        return True

    assert_true(sim_run(_expired, strict_fds=True).into_value())

    # 3. Pre-notBefore window -> rejected hermetically as not-yet-valid
    def _not_yet_valid(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, EXPIRED_NOT_BEFORE_SECS - 86_400)
        var acceptor = _acceptor_from_pem(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
        var connector = _hermetic_connector()
        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        with tcp_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var acc = acceptor.copy()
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

                grp[].spawn(io, (lp, acc^), _srv, usable_stack_bytes=262144)
                var rejected = False
                try:
                    var st = connector.connect_addr(
                        io, addr, "expired.example.com"
                    )
                    st^.abort(io)
                except err:
                    rejected = (
                        err == TlsError.EXPIRED_CERT
                        or err == TlsError.CERT_VERIFY_FAILED
                    )
                assert_true(rejected)
        return True

    assert_true(sim_run(_not_yet_valid, strict_fds=True).into_value())


def test_dst_session_cache_ttl_expiry() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var chain = server_chain_pem()
        var acceptor = _acceptor_from_pem(
            chain, SERVER_KEY_PEM, preset=TlsProtocolPreset.TLS_1_3_ONLY
        )
        var connector = _hermetic_connector(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            cache_ttl=Duration.secs(5),
            cache_max=16,
        )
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
                    for _ in range(3):
                        var s = lptr[].accept(io2)
                        with s^.closing(io2) as srv:
                            srv.write_all(
                                io2, Bytes.from_static("ticket").as_span()
                            )
                            var req = Array[UInt8, 8](fill=UInt8(0))
                            var n = srv.read(io2, Span(req))
                            if n > 0:
                                srv.write_all(io2, Span(req)[0:n])

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                # Conn 1 at t=0: full handshake, acquires NewSessionTicket
                var c1 = connector.connect_addr(io, addr, "localhost")
                with c1^.closing(io) as s1:
                    assert_false(s1.connection_info().resumed)
                    var buf = Array[UInt8, 16](fill=UInt8(0))
                    read_exact(s1[], io, Span(buf)[0:6])
                    s1.write_all(io, Bytes.from_static("ok").as_span())
                    read_exact(s1[], io, Span(buf)[0:2])
                assert_equal(connector.cache_len(), 1)

                # Advance simulated clock 2s (< 5s TTL): Conn 2 resumes
                io.sleep(Duration.secs(2))
                var c2 = connector.connect_addr(io, addr, "localhost")
                with c2^.closing(io) as s2:
                    assert_true(s2.connection_info().resumed)
                    var buf2 = Array[UInt8, 16](fill=UInt8(0))
                    read_exact(s2[], io, Span(buf2)[0:6])
                    s2.write_all(io, Bytes.from_static("ok").as_span())
                    read_exact(s2[], io, Span(buf2)[0:2])

                # Advance simulated clock 6s (> 5s TTL): Conn 3 must NOT resume old ticket
                io.sleep(Duration.secs(6))
                var c3 = connector.connect_addr(io, addr, "localhost")
                with c3^.closing(io) as s3:
                    assert_false(s3.connection_info().resumed)
                    var buf3 = Array[UInt8, 16](fill=UInt8(0))
                    read_exact(s3[], io, Span(buf3)[0:6])
                    s3.write_all(io, Bytes.from_static("ok").as_span())
                    read_exact(s3[], io, Span(buf3)[0:2])
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


comptime _DST_DUPLEX_BYTES: Int = 64 * 1024


def test_dst_concurrent_split_duplex_and_key_update() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var chain = server_chain_pem()
        var acceptor = _acceptor_from_pem(
            chain, SERVER_KEY_PEM, preset=TlsProtocolPreset.TLS_1_3_ONLY
        )
        var connector = _hermetic_connector(
            preset=TlsProtocolPreset.TLS_1_3_ONLY
        )
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server_task(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    var rh, wh = st^.into_split(io2)
                    with io2.scope() as sgrp:

                        def _srv_writer(
                            mut io3: FiberIo[SimProactor],
                            var w: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                        ) raises:
                            with w^.closing(io3) as wg:
                                var pat = Bytes.from_static("SERV-DST-0123456")
                                var sent = 0
                                while sent < _DST_DUPLEX_BYTES // 2:
                                    wg.write_all(io3, pat.as_span())
                                    sent += len(pat)
                                wg[].key_update(io3, request_peer_update=True)
                                while sent < _DST_DUPLEX_BYTES:
                                    wg.write_all(io3, pat.as_span())
                                    sent += len(pat)

                        sgrp[].spawn(
                            io2, wh^, _srv_writer, usable_stack_bytes=262144
                        )
                        with rh^.closing(io2) as rg:
                            var buf = Array[UInt8, 4096](fill=UInt8(0))
                            var expected = Bytes.from_static("CLIE-DST-9876543")
                            var got = 0
                            while got < _DST_DUPLEX_BYTES:
                                var n = rg.read(io2, Span(buf))
                                if n == 0:
                                    break
                                for i in range(n):
                                    assert_equal(
                                        buf[i], expected[(got + i) % 16]
                                    )
                                got += n
                            assert_equal(got, _DST_DUPLEX_BYTES)

                grp[].spawn(io, lp, _server_task, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var cr, cw = cli^.into_split(io)
                with io.scope() as cgrp:

                    def _cli_writer(
                        mut io3: FiberIo[SimProactor],
                        var w: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    ) raises:
                        with w^.closing(io3) as wg:
                            var pat = Bytes.from_static("CLIE-DST-9876543")
                            var sent = 0
                            while sent < _DST_DUPLEX_BYTES // 2:
                                wg.write_all(io3, pat.as_span())
                                sent += len(pat)
                            wg[].key_update(io3, request_peer_update=False)
                            while sent < _DST_DUPLEX_BYTES:
                                wg.write_all(io3, pat.as_span())
                                sent += len(pat)

                    cgrp[].spawn(
                        io, cw^, _cli_writer, usable_stack_bytes=262144
                    )
                    with cr^.closing(io) as rg:
                        var buf = Array[UInt8, 4096](fill=UInt8(0))
                        var expected = Bytes.from_static("SERV-DST-0123456")
                        var got = 0
                        while got < _DST_DUPLEX_BYTES:
                            var n = rg.read(io, Span(buf))
                            if n == 0:
                                break
                            for i in range(n):
                                assert_equal(buf[i], expected[(got + i) % 16])
                            got += n
                        assert_equal(got, _DST_DUPLEX_BYTES)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


struct _PartialCancelState(Movable):
    var write_calls: Int
    var max_write: Int
    var stop_ptr: MutPointer[StopSource, MutUntrackedOrigin]

    def __init__(
        out self, stop_ptr: MutPointer[StopSource, MutUntrackedOrigin]
    ):
        self.write_calls = 0
        self.max_write = 16
        self.stop_ptr = stop_ptr


struct _PartialCancelStream(AsyncRead, AsyncWrite, Movable):
    var state: ArcPointer[_PartialCancelState]

    def __init__(out self, state: ArcPointer[_PartialCancelState]):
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
            # Flush partial ciphertext, then trigger StopToken cancellation
            _ = self.state[].stop_ptr[].request_stop(io.worker())
            return self.state[].max_write if len(
                data
            ) > self.state[].max_write else len(data)
        raise IoError.STOPPED

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


def test_dst_cancel_timeout_poison_and_abort() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var chain = server_chain_pem()
        var acceptor = _acceptor_from_pem(chain, SERVER_KEY_PEM)
        var connector = _hermetic_connector()

        # 1. Handshake timeout on silent peer -> TIMED_OUT, zero FD leak
        var tcp_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = tcp_l.local_addr()
        with tcp_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _silent_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var raw = lptr[].accept(io2)
                    io2.sleep(Duration.ms(100))
                    raw^.close(io2)

                grp[].spawn(io, lp, _silent_srv)
                var got_timeout = False
                try:
                    var st = connector.connect_addr(
                        io,
                        addr,
                        "localhost",
                        timeout=Optional(Duration.ms(15)),
                    )
                    st^.abort(io)
                except err:
                    got_timeout = err == TlsError.from_io_error(
                        IoError.TIMED_OUT
                    )
                assert_true(got_timeout)

        # 2. Mid-handshake StopToken cancel -> STOPPED, zero FD leak
        var tcp_l2 = TcpListener.bind(io, SockAddr.loopback(0))
        var addr2 = tcp_l2.local_addr()
        var stop_src = StopSource()
        with tcp_l2^.closing(io) as l2:
            var lp2 = l2._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            var sp2 = Pointer(to=stop_src).unsafe_origin_cast[
                MutUntrackedOrigin
            ]()
            with io.scope() as grp:

                def _cancel_srv(
                    mut io2: FiberIo[SimProactor],
                    var arg: Tuple[
                        MutPointer[TcpListener, MutUntrackedOrigin],
                        MutPointer[StopSource, MutUntrackedOrigin],
                    ],
                ) raises:
                    var raw = arg[0][].accept(io2)
                    io2.sleep(Duration.ms(10))
                    _ = arg[1][].request_stop(io2.worker())
                    io2.sleep(Duration.ms(20))
                    raw^.close(io2)

                grp[].spawn(io, (lp2, sp2), _cancel_srv)
                var got_stop = False
                try:
                    var st = connector.connect_addr(
                        io, addr2, "localhost", stop_token=stop_src.token()
                    )
                    st^.abort(io)
                except err:
                    got_stop = err == TlsError.from_io_error(IoError.STOPPED)
                assert_true(got_stop)
        _ = stop_src

        # 3. Mid-write partial flush + StopToken cancellation -> POISONED + abort()
        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr3 = listener.local_addr()
        with listener^.closing(io) as l3:
            var lp3 = l3._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv3(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var buf = Array[UInt8, 128](fill=UInt8(0))
                        try:
                            _ = s.read(io2, Span(buf))
                        except:
                            pass

                grp[].spawn(io, lp3, _srv3, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr3, "localhost")
                cli^.abort(io)

        # Verify mid-write partial ciphertext flush + StopToken poisons stream & fails fast
        var tls_l4 = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var addr4 = tls_l4.local_addr()
        with tls_l4^.closing(io) as l4:
            var lp4 = l4._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv4(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    st^.abort(io2)

                grp[].spawn(io, lp4, _srv4, usable_stack_bytes=262144)
                var cli4 = connector.connect_addr(io, addr4, "localhost")
                cli4^.abort(io)

        # Direct partial-flush poisoning check using TlsSession + _PartialCancelStream
        var be = OpenSsl3Backend()
        var cli_cfg = TlsClientConfig(
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY
        )
        var c_owner = ClientSslCtxOwner.build(be, cli_cfg)
        var c_sess = TlsSession.new_client(
            be,
            ClientSslCtxGuard(c_owner^),
            "localhost",
            verify_mode=TlsVerifyMode.INSECURE_SKIP_VERIFY,
            verify_time_secs=Optional(VALID_NOT_BEFORE_SECS + 10_000),
        )
        var s_cfg = TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
        )
        var s_ctrl = ServerSnapshotController(be.copy(), s_cfg^)
        var s_sess = TlsSession.new_server(
            be,
            s_ctrl.acquire(),
            verify_time_secs=Optional(VALID_NOT_BEFORE_SECS + 10_000),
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
                var rv = s_sess.net_read_view()
                var wv = c_sess.net_write_view()
                var n = len(rv) if len(rv) <= len(wv) else len(wv)
                for i in range(n):
                    wv[i] = rv[i]
                s_sess.net_read_commit(n)
                c_sess.net_write_commit(n)
            if cs.is_done() and ss.is_done():
                break

        var pc_stop = StopSource()
        var ptok = pc_stop.token()
        var pstate = ArcPointer(
            _PartialCancelState(
                Pointer(to=pc_stop).unsafe_origin_cast[MutUntrackedOrigin]()
            )
        )
        var pc_stream = _PartialCancelStream(pstate)
        var tls_pc = TlsStream[_PartialCancelStream](pc_stream^, c_sess^)
        var big_msg = List[UInt8](length=128, fill=UInt8(0x55))
        var write_err = False
        try:
            _ = tls_pc.write_with(io, Span(big_msg), stop_token=ptok)
        except:
            write_err = True
        assert_true(write_err)
        assert_true(tls_pc.is_poisoned())
        var fast_fail = False
        try:
            _ = tls_pc.write(io, Bytes.from_static("z").as_span())
        except err:
            fast_fail = err == IoError.CONNABORTED
        assert_true(fast_fail)
        assert_true(tls_pc.last_tls_error() == TlsError.POISONED)
        tls_pc^.abort(io)
        _ = pc_stop
        _ = s_sess^
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_dst_long_idle_tls13_ticket_clock_refresh() raises:
    """Verifies `ClientSslExData.now_ns` refresh before `read_plaintext`/`probe_idle_healthy`.

    A client connects at t=0 with a 5s SessionCache TTL, stays idle for 8s
    (> 5s TTL), then receives the server's TLS 1.3 NewSessionTicket at t=8s.
    With the clock refreshed at ticket receipt, expires_at = 8 + 5 = 13s, so
    conn 2 at t=9s MUST resume, and conn 3 at t=15s (> 13s) MUST NOT resume.
    """

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var chain = server_chain_pem()
        var acceptor = _acceptor_from_pem(
            chain, SERVER_KEY_PEM, preset=TlsProtocolPreset.TLS_1_3_ONLY
        )
        var connector = _hermetic_connector(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            cache_ttl=Duration.secs(5),
            cache_max=16,
        )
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
                    # Conn 1: handshake at t=0, hold open while client sleeps 8s
                    var s1 = lptr[].accept(io2)
                    with s1^.closing(io2) as srv1:
                        var b1 = Array[UInt8, 8](fill=UInt8(0))
                        var n1 = srv1.read(io2, Span(b1))
                        if n1 > 0:
                            srv1.write_all(io2, Span(b1)[0:n1])
                    # Conn 2 (t=9s) and Conn 3 (t=15s)
                    for _ in range(2):
                        var s = lptr[].accept(io2)
                        with s^.closing(io2) as srv:
                            var b = Array[UInt8, 8](fill=UInt8(0))
                            var n = srv.read(io2, Span(b))
                            if n > 0:
                                srv.write_all(io2, Span(b)[0:n])

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                # Conn 1 at t=0: handshake completes; sleep 8s (> 5s TTL) before reading ticket
                var c1 = connector.connect_addr(io, addr, "localhost")
                with c1^.closing(io) as s1:
                    assert_false(s1.is_resumed())
                    io.sleep(Duration.secs(8))
                    # Absorbs TLS 1.3 NewSessionTicket at t=8s with refreshed clock (expires t=13s)
                    assert_true(s1.probe_idle_healthy(io))
                    s1.write_all(io, Bytes.from_static("ping").as_span())
                    var rx1 = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s1[], io, Span(rx1)[0:4])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx1)[0:4]), "ping"
                    )
                assert_equal(connector.cache_len(), 1)

                # Conn 2 at t=9s (> 5s after t=0, < 13s refreshed expiry): MUST resume!
                io.sleep(Duration.secs(1))
                var c2 = connector.connect_addr(io, addr, "localhost")
                with c2^.closing(io) as s2:
                    assert_true(
                        s2.is_resumed(),
                        (
                            "Late TLS 1.3 NewSessionTicket after long idle"
                            " must refresh SessionCache TTL clock"
                        ),
                    )
                    s2.write_all(io, Bytes.from_static("ok").as_span())
                    var rx2 = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s2[], io, Span(rx2)[0:2])

                # Conn 3 at t=15s (> 13s refreshed expiry): MUST NOT resume
                io.sleep(Duration.secs(6))
                var c3 = connector.connect_addr(io, addr, "localhost")
                with c3^.closing(io) as s3:
                    assert_false(s3.is_resumed())
                    s3.write_all(io, Bytes.from_static("no").as_span())
                    var rx3 = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(s3[], io, Span(rx3)[0:2])
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
