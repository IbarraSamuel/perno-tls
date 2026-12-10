from std.collections import Array, List
from std.ffi import c_size_t
from std.memory import MutPointer
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopSource,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import AsyncRead, AsyncWrite, MemStream, read_exact
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io
from perno.proactor import SimProactor
from perno.spi import (
    AsyncClose,
    AsyncWriteVectored,
    Proactor,
    Runtime,
    SplittableStream,
    iovec,
    with_default_runtime,
)
from perno_tls import (
    CertKeyPair,
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsWriteHalf,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConnector,
    TlsError,
    TlsListener,
    TlsReadHalf,
    TlsServerConfig,
    TlsStream,
    TlsVersion,
    TlsWriteHalf,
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


def _make_acceptor() raises -> TlsAcceptor:
    var s_chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(
            s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
    )
    cfg.tls_config.alpn_protocols.append(String("http/1.1"))
    return TlsAcceptor(cfg^)


def _make_connector() raises -> TlsConnector:
    var cfg = TlsClientConfig()
    cfg.tls_config.alpn_protocols.append(String("http/1.1"))
    var store = RootCertStore.empty()
    _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    cfg.root_store = Optional(store^)
    return TlsConnector(cfg^)


def test_maybe_tls_compact_size() raises:
    assert_true(size_of[MaybeTlsStream[TcpStream]]() < 512)


def test_maybe_tls_plain_and_tls_roundtrip() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_acceptor()
        var connector = _make_connector()

        # 1) Plain TcpStream wrapped in MaybeTlsStream
        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var plain_addr = plain_l.local_addr()
        with plain_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _plain_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var sock = lptr[].accept(io2)
                    var ms = MaybeTlsStream[TcpStream].plain(sock^)
                    assert_false(ms.is_tls())
                    assert_false(ms.is_poisoned())
                    assert_true(ms.last_tls_error() == TlsError.OK)
                    assert_true(ms.connection_info() is None)
                    with ms^.closing(io2) as s:
                        var buf = Array[UInt8, 64](fill=UInt8(0))
                        read_exact(s[], io2, Span(buf)[0:15])
                        s.write_all(io2, Span(buf)[0:15])

                grp[].spawn(io, lp, _plain_srv)
                var csock = TcpStream.connect(io, plain_addr)
                var cm = MaybeTlsStream[TcpStream].plain(csock^)
                with cm^.closing(io) as c:
                    assert_false(c.is_tls())
                    assert_true(c.connection_info() is None)
                    var chain = BufChain()
                    chain.push(Bytes.from_static("plain-"))
                    chain.push(Bytes.from_static("maybe-tls"))
                    var n_total = len(chain)
                    _ = c.write_chain(io, chain)
                    var rbuf = Array[UInt8, 64](fill=UInt8(0))
                    read_exact(c[], io, Span(rbuf)[0:n_total])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rbuf)[0:n_total]),
                        "plain-maybe-tls",
                    )

        # 2) TLS stream wrapped in MaybeTlsStream
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var tls_addr = tls_l.local_addr()
        with tls_l^.closing(io) as tl:
            var tlp = tl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _tls_srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var ts = lptr[].accept(io2)
                    var ms = MaybeTlsStream[TcpStream].tls(ts^)
                    assert_true(ms.is_tls())
                    assert_true(ms.connection_info() is not None)
                    with ms^.closing(io2) as s:
                        var buf = Array[UInt8, 64](fill=UInt8(0))
                        read_exact(s[], io2, Span(buf)[0:19])
                        s.write_all(io2, Span(buf)[0:19])

                grp[].spawn(io, tlp, _tls_srv)
                var c_tls = connector.connect_addr(io, tls_addr, "localhost")
                var cm_tls = MaybeTlsStream[TcpStream].tls(c_tls^)
                with cm_tls^.closing(io) as c:
                    assert_true(c.is_tls())
                    assert_true(c.connection_info() is not None)
                    var chain = BufChain()
                    chain.push(Bytes.from_static("encrypted-"))
                    chain.push(Bytes.from_static("maybe-tls"))
                    var n_total = len(chain)
                    _ = c.write_chain(io, chain)
                    var rbuf = Array[UInt8, 64](fill=UInt8(0))
                    read_exact(c[], io, Span(rbuf)[0:n_total])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rbuf)[0:n_total]),
                        "encrypted-maybe-tls",
                    )
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_maybe_tls_split_reunite_and_mismatch() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_acceptor()
        var connector = _make_connector()

        # 1) Plain + TLS split & reunite on matching variants
        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var plain_addr = plain_l.local_addr()
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var tls_addr = tls_l.local_addr()

        with plain_l^.closing(io) as pl:
            var plp = pl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with tls_l^.closing(io) as tl:
                var tlp = tl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
                with io.scope() as grp:

                    def _plain_echo(
                        mut io2: FiberIo[SimProactor],
                        var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                    ) raises:
                        for _ in range(2):
                            var sock = lptr[].accept(io2)
                            var ms = MaybeTlsStream[TcpStream].plain(sock^)
                            var rh, wh = ms^.into_split(io2)
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            var n = 0
                            var got_err = False
                            try:
                                n = rh.read(io2, Span(buf))
                            except:
                                got_err = True
                            if got_err:
                                rh^.abort(io2)
                                wh^.abort(io2)
                            else:
                                if n > 0:
                                    wh.write_all(io2, Span(buf)[0:n])
                                var re = rh^.reunite(wh^)
                                re^.close(io2)

                    def _tls_echo(
                        mut io2: FiberIo[SimProactor],
                        var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                    ) raises:
                        for _ in range(2):
                            var ts = lptr[].accept(io2)
                            var ms = MaybeTlsStream[TcpStream].tls(ts^)
                            var rh, wh = ms^.into_split(io2)
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            var n = 0
                            var got_err = False
                            try:
                                n = rh.read(io2, Span(buf))
                            except:
                                got_err = True
                            if got_err:
                                rh^.abort(io2)
                                wh^.abort(io2)
                            else:
                                if n > 0:
                                    wh.write_all(io2, Span(buf)[0:n])
                                var re = rh^.reunite(wh^)
                                re^.close(io2)

                    grp[].spawn(io, plp, _plain_echo)
                    grp[].spawn(io, tlp, _tls_echo)

                    # Matching reunite (plain & tls)
                    var pc1 = MaybeTlsStream[TcpStream].plain(
                        TcpStream.connect(io, plain_addr)
                    )
                    var pr1, pw1 = pc1^.into_split(io)
                    pw1.write_all(io, Bytes.from_static("hi-p").as_span())
                    var pb = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(pr1, io, Span(pb)[0:4])
                    var p_re = pr1^.reunite(pw1^)
                    p_re^.close(io)

                    var tc1 = MaybeTlsStream[TcpStream].tls(
                        connector.connect_addr(io, tls_addr, "localhost")
                    )
                    var tr1, tw1 = tc1^.into_split(io)
                    tw1.write_all(io, Bytes.from_static("hi-t").as_span())
                    var tb = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(tr1, io, Span(tb)[0:4])
                    var t_re = tr1^.reunite(tw1^)
                    t_re^.close(io)

                    # Mismatched reunite (plain read half + tls write half) -> NOT_SPLITTABLE
                    var pc2 = MaybeTlsStream[TcpStream].plain(
                        TcpStream.connect(io, plain_addr)
                    )
                    var tc2 = MaybeTlsStream[TcpStream].tls(
                        connector.connect_addr(io, tls_addr, "localhost")
                    )
                    var pr2, pw2 = pc2^.into_split(io)
                    var tr2, tw2 = tc2^.into_split(io)

                    var mismatch = False
                    try:
                        var _bad = pr2^.reunite(tw2^)
                        _bad^.abort(io)
                    except err:
                        mismatch = err == TlsError.NOT_SPLITTABLE
                    assert_true(mismatch)
                    pw2^.abort(io)
                    tr2^.abort(io)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


struct _MaybeLinR(AsyncRead, not Deinitable, Movable):
    def __init__(out self):
        pass

    def read[
        I: Io
    ](mut self, mut io: I, buf: Span[mut=True, UInt8, _]) raises IoError -> Int:
        _ = buf
        return 0


struct _MaybeLinW(AsyncWrite, not Deinitable, Movable):
    def __init__(out self):
        pass

    def write[
        I: Io
    ](mut self, mut io: I, data: Span[UInt8, _]) raises IoError -> Int:
        return len(data)

    def flush[I: Io](mut self, mut io: I) raises IoError:
        pass

    def shutdown_write[I: Io](mut self, mut io: I) raises IoError:
        pass


def test_maybe_tls_accessors_read_write_with_and_conditional_deinit() raises:
    comptime assert not conforms_to(
        MaybeTlsReadHalf[_MaybeLinR, _MaybeLinW], Deinitable
    )
    comptime assert not conforms_to(
        MaybeTlsWriteHalf[_MaybeLinR, _MaybeLinW], Deinitable
    )

    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_proactor_wall_secs(io, VALID_NOT_BEFORE_SECS + 10_000)
        var acceptor = _make_acceptor()
        var connector = _make_connector()

        # 1. Plain MaybeTlsStream: accessors, read_with timeout, StopToken cancellation, EOF tracking
        var pl = TcpListener.bind(io, SockAddr.loopback(0))
        var paddr = pl.local_addr()
        with pl^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _psrv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var sock = lptr[].accept(io2)
                    io2.sleep(Duration.ms(100))
                    sock^.close(io2)

                grp[].spawn(io, lp, _psrv)
                var cm = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, paddr)
                )
                with cm^.closing(io) as c:
                    assert_false(c.is_tls())
                    assert_true(c.selected_alpn() is None)
                    assert_true(c.server_name() is None)
                    assert_true(c.protocol_version() is None)
                    assert_false(c.is_resumed())
                    assert_false(c.is_read_eof())
                    assert_true(c.fd() >= Int32(0))
                    assert_equal(c.peer_addr(io).port(), paddr.port())
                    _ = c.local_addr(io)

                    # read_with timeout on plain variant
                    var buf = Array[UInt8, 16](fill=UInt8(0))
                    var got_to = False
                    try:
                        _ = c.read_with(
                            io, Span(buf), timeout=Optional(Duration.ms(20))
                        )
                    except err:
                        got_to = err == IoError.TIMED_OUT
                    assert_true(got_to)

                    # read_with pre-cancelled StopToken on plain variant
                    var stop_src = StopSource()
                    _ = stop_src.request_stop(io.worker())
                    var got_stop = False
                    try:
                        _ = c.read_with(
                            io, Span(buf), stop_token=stop_src.token()
                        )
                    except err:
                        got_stop = err == IoError.STOPPED
                    assert_true(got_stop)

                    # Peer closes at 100ms -> read returns 0 -> is_read_eof() == True
                    var n = c.read_with(
                        io, Span(buf), timeout=Optional(Duration.ms(200))
                    )
                    assert_equal(n, 0)
                    assert_true(c.is_read_eof())

        # 2. TLS MaybeTlsStream & split halves: accessors & read_with timeout
        var tl = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var taddr = tl.local_addr()
        with tl^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _tsrv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var ts = lptr[].accept(io2)
                    io2.sleep(Duration.ms(80))
                    ts^.close(io2)

                grp[].spawn(io, lp, _tsrv, usable_stack_bytes=262144)
                var ct = MaybeTlsStream[TcpStream].tls(
                    connector.connect_addr(io, taddr, "localhost")
                )
                assert_equal(ct.selected_alpn().value(), "http/1.1")
                assert_equal(ct.server_name().value(), "localhost")
                assert_true(
                    ct.protocol_version() == Optional(TlsVersion.TLS_1_3)
                )
                assert_false(ct.is_resumed())
                assert_true(ct.fd() >= Int32(0))
                assert_equal(ct.peer_addr(io).port(), taddr.port())
                _ = ct.local_addr(io)

                var rh, wh = ct^.into_split(io)
                with rh^.closing(io) as r:
                    with wh^.closing(io) as w:
                        assert_equal(r.selected_alpn().value(), "http/1.1")
                        assert_equal(w.selected_alpn().value(), "http/1.1")
                        assert_equal(r.server_name().value(), "localhost")
                        assert_equal(w.server_name().value(), "localhost")
                        assert_true(r.fd() >= Int32(0))
                        assert_true(w.fd() >= Int32(0))
                        assert_equal(r.peer_addr(io).port(), taddr.port())
                        assert_equal(w.peer_addr(io).port(), taddr.port())
                        var buf = Array[UInt8, 16](fill=UInt8(0))
                        var got_to = False
                        try:
                            _ = r.read_with(
                                io, Span(buf), timeout=Optional(Duration.ms(20))
                            )
                        except err:
                            got_to = err == IoError.TIMED_OUT
                        assert_true(got_to)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_maybe_tls_plain_write_chain_writev_timeout_cancel_and_traits() raises:
    # Verify Wave 2 standardized trait conformances across all stream/half/listener types
    comptime assert conforms_to(TlsStream[TcpStream], AsyncClose)
    comptime assert conforms_to(TlsStream[TcpStream], AsyncWriteVectored)
    comptime assert conforms_to(TlsStream[TcpStream], SplittableStream)
    comptime assert not conforms_to(TlsStream[MemStream], SplittableStream)
    comptime assert conforms_to(
        TlsReadHalf[OwnedReadHalf, OwnedWriteHalf], AsyncClose
    )
    comptime assert conforms_to(
        TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf], AsyncClose
    )
    comptime assert conforms_to(
        TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf], AsyncWriteVectored
    )
    comptime assert conforms_to(TlsListener, AsyncClose)
    comptime assert conforms_to(MaybeTlsStream[TcpStream], AsyncClose)
    comptime assert conforms_to(MaybeTlsStream[TcpStream], AsyncWriteVectored)
    comptime assert conforms_to(MaybeTlsStream[TcpStream], SplittableStream)
    comptime assert not conforms_to(MaybeTlsStream[MemStream], SplittableStream)
    comptime assert conforms_to(
        MaybeTlsReadHalf[OwnedReadHalf, OwnedWriteHalf], AsyncClose
    )
    comptime assert conforms_to(
        MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf], AsyncClose
    )
    comptime assert conforms_to(
        MaybeTlsWriteHalf[OwnedReadHalf, OwnedWriteHalf], AsyncWriteVectored
    )

    def _run_plain_writev[P: Proactor](mut io: FiberIo[P]) raises -> Bool:
        # Build a 20-segment chain (> 16 iovecs) to exercise multi-batch writev
        var expected = List[UInt8]()
        var ch1 = BufChain()
        var ch2 = BufChain()
        for i in range(20):
            var seg = List[UInt8](length=128, fill=UInt8(0x41 + (i % 26)))
            for b in seg:
                expected.append(b)
            var bs = Bytes.copy_from(Span(seg))
            ch1.push(bs.copy())
            ch2.push(bs^)
        var expected_len = len(expected)

        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var addr = plain_l.local_addr()
        with plain_l^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[P],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises {imm expected_len}:
                    # Conn 1: full stream echo (20-seg write_chain + 2-iovec write_vectored)
                    var s1 = lptr[].accept(io2)
                    var m1 = MaybeTlsStream[TcpStream].plain(s1^)
                    with m1^.closing(io2) as ms:
                        var rx = List[UInt8](
                            length=expected_len + 10, fill=UInt8(0)
                        )
                        read_exact(ms[], io2, Span(rx))
                        ms.write_all(io2, Span(rx))

                    # Conn 2: split half echo (20-seg write_chain + 2-iovec write_vectored)
                    var s2 = lptr[].accept(io2)
                    var m2 = MaybeTlsStream[TcpStream].plain(s2^)
                    var rh, wh = m2^.into_split(io2)
                    with rh^.closing(io2) as r:
                        with wh^.closing(io2) as w:
                            var rx2 = List[UInt8](
                                length=expected_len + 10, fill=UInt8(0)
                            )
                            read_exact(r[], io2, Span(rx2))
                            w.write_all(io2, Span(rx2))

                grp[].spawn(io, lp, _srv)

                # 1. Plain MaybeTlsStream: write_chain_with (writev) + StopToken + write_vectored
                var c1 = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, addr)
                )
                with c1^.closing(io) as c:
                    var stop_src = StopSource()
                    _ = stop_src.request_stop(io.worker())
                    var stopped = False
                    try:
                        _ = c.write_chain_with(
                            io,
                            ch1,
                            timeout=Optional(Duration.secs(2)),
                            stop_token=stop_src.token(),
                        )
                    except err:
                        stopped = err == IoError.STOPPED
                    assert_true(stopped)
                    assert_equal(len(ch1), expected_len)

                    var wrote = c.write_chain_with(
                        io, ch1, timeout=Optional(Duration.secs(5))
                    )
                    assert_equal(wrote, expected_len)
                    assert_true(ch1.is_empty())

                    # 2-iovec write_vectored
                    var p1 = Bytes.from_static("hello")
                    var p2 = Bytes.from_static("world")
                    var iovs = Array[iovec, 2](fill=iovec())
                    iovs[0] = iovec(
                        Optional(
                            p1.as_span()
                            .unsafe_ptr()
                            .unsafe_mut_cast[True]()
                            .unsafe_bitcast[NoneType]()
                            .unsafe_origin_cast[MutUntrackedOrigin]()
                        ),
                        c_size_t(5),
                    )
                    iovs[1] = iovec(
                        Optional(
                            p2.as_span()
                            .unsafe_ptr()
                            .unsafe_mut_cast[True]()
                            .unsafe_bitcast[NoneType]()
                            .unsafe_origin_cast[MutUntrackedOrigin]()
                        ),
                        c_size_t(5),
                    )
                    var v_total = 0
                    while v_total < 10:
                        var vn = c.write_vectored(io, Span(iovs))
                        v_total += vn
                        if v_total < 10:
                            # Advance remaining slice for short-write resilience
                            if v_total < 5:
                                iovs[0] = iovec(
                                    Optional(
                                        p1.as_span()
                                        .unsafe_ptr()
                                        .unsafe_offset(v_total)
                                        .unsafe_mut_cast[True]()
                                        .unsafe_bitcast[NoneType]()
                                        .unsafe_origin_cast[
                                            MutUntrackedOrigin
                                        ]()
                                    ),
                                    c_size_t(5 - v_total),
                                )
                            else:
                                iovs[0] = iovec()
                                iovs[1] = iovec(
                                    Optional(
                                        p2.as_span()
                                        .unsafe_ptr()
                                        .unsafe_offset(v_total - 5)
                                        .unsafe_mut_cast[True]()
                                        .unsafe_bitcast[NoneType]()
                                        .unsafe_origin_cast[
                                            MutUntrackedOrigin
                                        ]()
                                    ),
                                    c_size_t(10 - v_total),
                                )
                    assert_equal(v_total, 10)

                    var got = List[UInt8](
                        length=expected_len + 10, fill=UInt8(0)
                    )
                    read_exact(c[], io, Span(got))
                    for i in range(expected_len):
                        assert_equal(got[i], expected[i])
                    assert_equal(
                        String(
                            unsafe_from_utf8=Span(got)[
                                expected_len : expected_len + 10
                            ]
                        ),
                        "helloworld",
                    )

                # 2. Plain MaybeTlsWriteHalf: write_chain_with (writev) + StopToken + write_vectored
                var c2 = MaybeTlsStream[TcpStream].plain(
                    TcpStream.connect(io, addr)
                )
                var cr, cw = c2^.into_split(io)
                with cr^.closing(io) as r:
                    with cw^.closing(io) as w:
                        var stop_src2 = StopSource()
                        _ = stop_src2.request_stop(io.worker())
                        var stopped2 = False
                        try:
                            _ = w.write_chain_with(
                                io,
                                ch2,
                                timeout=Optional(Duration.secs(2)),
                                stop_token=stop_src2.token(),
                            )
                        except err:
                            stopped2 = err == IoError.STOPPED
                        assert_true(stopped2)
                        assert_equal(len(ch2), expected_len)

                        var wrote2 = w.write_chain_with(
                            io, ch2, timeout=Optional(Duration.secs(5))
                        )
                        assert_equal(wrote2, expected_len)
                        assert_true(ch2.is_empty())

                        var tail = Bytes.from_static("SPLIT-VEC!")
                        var vi = Array[iovec, 1](fill=iovec())
                        vi[0] = iovec(
                            Optional(
                                tail.as_span()
                                .unsafe_ptr()
                                .unsafe_mut_cast[True]()
                                .unsafe_bitcast[NoneType]()
                                .unsafe_origin_cast[MutUntrackedOrigin]()
                            ),
                            c_size_t(10),
                        )
                        var vw = 0
                        while vw < 10:
                            var vn = w.write_vectored(io, Span(vi))
                            vw += vn
                            if vw < 10:
                                vi[0] = iovec(
                                    Optional(
                                        tail.as_span()
                                        .unsafe_ptr()
                                        .unsafe_offset(vw)
                                        .unsafe_mut_cast[True]()
                                        .unsafe_bitcast[NoneType]()
                                        .unsafe_origin_cast[
                                            MutUntrackedOrigin
                                        ]()
                                    ),
                                    c_size_t(10 - vw),
                                )

                        var got2 = List[UInt8](
                            length=expected_len + 10, fill=UInt8(0)
                        )
                        read_exact(r[], io, Span(got2))
                        for i in range(expected_len):
                            assert_equal(got2[i], expected[i])
                        assert_equal(
                            String(
                                unsafe_from_utf8=Span(got2)[
                                    expected_len : expected_len + 10
                                ]
                            ),
                            "SPLIT-VEC!",
                        )
        return True

    assert_true(
        sim_run(_run_plain_writev[SimProactor], strict_fds=True).into_value()
    )

    def _run_live[P: Proactor](mut rt: Runtime[P]) raises -> Bool:
        return rt.run_fiber(_run_plain_writev[P])

    assert_true(
        with_default_runtime[Bool, _run_live](RuntimeConfig(num_p_shards=1))
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
