from std.memory import MutPointer
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno import (
    FiberIo,
    IoError,
    SockAddr,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.io.stream import read_exact
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.proactor import SimProactor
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
    TlsServerConfig,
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
                            var rh, wh = ms^.into_split()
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
                            var rh, wh = ms^.into_split()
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
                    var pr1, pw1 = pc1^.into_split()
                    pw1.write_all(io, Bytes.from_static("hi-p").as_span())
                    var pb = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(pr1, io, Span(pb)[0:4])
                    var p_re = pr1^.reunite(pw1^)
                    p_re^.close(io)

                    var tc1 = MaybeTlsStream[TcpStream].tls(
                        connector.connect_addr(io, tls_addr, "localhost")
                    )
                    var tr1, tw1 = tc1^.into_split()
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
                    var pr2, pw2 = pc2^.into_split()
                    var tr2, tw2 = tc2^.into_split()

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


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
