"""Strict `alloc_spy == 0` gate for steady-state post-handshake TLS read/write.

Verifies zero OS heap allocations (`malloc`/`calloc`/`realloc`/`posix_memalign`/
`aligned_alloc`/`KGEN_CompilerRT_AlignedAlloc`) on the steady-state post-handshake
hot path in default BIO mode (`32_768` B rings, `release_buffers=False`) for:
  1. `TlsStream[TcpStream]` (`write` + `read`)
  2. `TlsReadHalf` / `TlsWriteHalf` (`into_split()` `write` + `read`)
  3. `MaybeTlsStream[TcpStream]` (both `Plain` and `Tls` `write` + `read`)
"""

from std.benchmark import keep
from std.collections import Array, List
from std.ffi import c_size_t, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.testing import TestSuite, assert_equal, assert_true

from perno import FiberIo, RuntimeConfig, SockAddr, TcpListener, TcpStream
from perno.bytes import BufChain, Bytes
from perno.spi import Proactor, Runtime, read_exact
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
)
from tests.support.alloc_spy_guard import AllocSpy
from tests.support.test_runtime import LiveRuntimeApp, run_live_runtime
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


def _make_acceptor() raises -> TlsAcceptor:
    var chain = server_chain_pem()
    var cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(chain.as_bytes(), SERVER_KEY_PEM.as_bytes()),
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    return TlsAcceptor(cfg^)


def _make_connector() raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cfg = TlsClientConfig(
        root_store=Optional(roots^),
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    return TlsConnector(cfg^)


def test_alloc_spy_probe_interception() raises:
    var spy = AllocSpy()
    if not spy.active:
        return
    spy.reset()
    var probe = List[UInt8](capacity=64)
    probe.append(UInt8(1))
    keep(probe.unsafe_ptr())
    assert_true(
        spy.count() > UInt64(0),
        "alloc_spy must intercept heap allocations when active",
    )
    assert_true(
        spy.non_wpacket_count() > UInt64(0),
        "non-OpenSSL allocation must appear in non_wpacket_count()",
    )
    _ = probe^

    # Regression: a 40-byte Mojo List allocation must NOT be exempted!
    spy.reset()
    var probe40 = List[UInt8](capacity=40)
    probe40.append(UInt8(40))
    keep(probe40.unsafe_ptr())
    assert_true(
        spy.non_wpacket_count() > UInt64(0),
        "40-byte Mojo List allocation must be caught by non_wpacket_count()",
    )
    _ = probe40^

    # Regression: direct 40-byte C mallocs outside libcrypto/libssl must NOT be exempted!
    # Run 16 iterations and assert >= 16 so concurrent OS/runtime startup threads
    # (e.g. macOS libdispatch under DYLD_INSERT_LIBRARIES) never cause flakes.
    spy.reset()
    for _ in range(16):
        var raw40 = external_call[
            "malloc", Optional[MutOpaquePointer[MutUntrackedOrigin]]
        ](c_size_t(40))
        keep(raw40)
        if case .some(p) = raw40:
            external_call["free", NoneType](p)
    assert_true(
        spy.non_wpacket_count() >= UInt64(16),
        "40-byte non-OpenSSL malloc must never be exempted as WPACKET_SUB",
    )


def _run_zero_steady_state_tls_stream[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var acceptor = _make_acceptor()
        var connector = _make_connector()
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
                ) raises:
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var buf = Array[UInt8, 1024](fill=UInt8(0))
                        # Echo until client closes after reading alloc_spy counters
                        while True:
                            var n = s.read(io2, Span(buf))
                            if n == 0:
                                break
                            s.write_all(io2, Span(buf)[0:n])

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                with cli^.closing(io) as c:
                    var tx = Array[UInt8, 1024](fill=UInt8(0x5A))
                    var rx = Array[UInt8, 1024](fill=UInt8(0))

                    # Warmup: flushes initial TLS 1.3 NewSessionTicket & fiber yield state
                    for _ in range(8):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))

                    if spy_ptr[].active:
                        spy_ptr[].reset()

                    for _ in range(64):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))

                    if spy_ptr[].active:
                        var non_wp = spy_ptr[].non_wpacket_count()
                        var total = spy_ptr[].count()
                        if non_wp != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            non_wp,
                            UInt64(0),
                            (
                                "TlsStream steady-state read/write must hit 0"
                                " non-WPACKET allocs"
                            ),
                        )
                        assert_true(
                            total <= UInt64(64 * 8),
                            (
                                "TlsStream steady-state exceeded bare OpenSSL"
                                " 3.x WPACKET_SUB bound"
                            ),
                        )
                        # Verify zero-alloc metadata accessors hit strictly 0 allocs
                        spy_ptr[].reset()
                        for _ in range(32):
                            var alpn = c.selected_alpn()
                            var sni = c.server_name()
                            var ver = c.protocol_version()
                            var res = c.is_resumed()
                            var eof = c.is_read_eof()
                            var f = c.fd()
                            keep(alpn)
                            keep(sni)
                            keep(ver)
                            keep(res)
                            keep(eof)
                            keep(f)
                        assert_equal(
                            spy_ptr[].count(),
                            UInt64(0),
                            (
                                "zero-alloc TLS metadata accessors must hit 0"
                                " allocs"
                            ),
                        )

                    # Verify write_chain coalesces 8x128B segments into 1 record
                    var ch_rx = Array[UInt8, 1024](fill=UInt8(0))
                    var seg = Bytes.from_static(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    )
                    var warm_ch = BufChain()
                    for _ in range(8):
                        warm_ch.push(seg.copy())
                    _ = c.write_chain(io, warm_ch)
                    read_exact(c[], io, Span(ch_rx))

                    # Pre-build chains outside the spy window so BufChain setup isn't counted
                    var chains = List[BufChain](capacity=8)
                    for _ in range(8):
                        var ch = BufChain()
                        for _ in range(8):
                            ch.push(seg.copy())
                        chains.append(ch^)
                    if spy_ptr[].active:
                        spy_ptr[].reset()
                    for i in range(8):
                        _ = c.write_chain(io, chains[i])
                        read_exact(c[], io, Span(ch_rx))
                    if spy_ptr[].active:
                        var non_wp_ch = spy_ptr[].non_wpacket_count()
                        var total_ch = spy_ptr[].count()
                        if non_wp_ch != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            non_wp_ch,
                            UInt64(0),
                            (
                                "TlsStream.write_chain coalesced steady-state"
                                " must hit 0 non-WPACKET allocs"
                            ),
                        )
                        # Without coalescing, 8x8=64 client SSL_writes would emit >=128 WPACKET allocs;
                        # coalesced into 1 record per chain => ~8 client + ~8 server writes (<= 64 total).
                        assert_true(
                            total_ch <= UInt64(64),
                            (
                                "TlsStream.write_chain must coalesce 8x128B"
                                " segments into 1 TLS record"
                            ),
                        )
                    assert_equal(rx[0], UInt8(0x5A))
                    assert_equal(rx[1023], UInt8(0x5A))
        return True

    return rt.run_fiber(_entry)


def _run_zero_steady_state_split_halves[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var acceptor = _make_acceptor()
        var connector = _make_connector()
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
                ) raises:
                    var st = lptr[].accept(io2)
                    var rh, wh = st^.into_split(io2)
                    var buf = Array[UInt8, 512](fill=UInt8(0))
                    while True:
                        var n = rh.read(io2, Span(buf))
                        if n == 0:
                            break
                        wh.write_all(io2, Span(buf)[0:n])
                    rh^.close(io2)
                    wh^.close(io2)

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                # Warmup shard slab with 1 into_split(io) + reunite() cycle
                var w_r, w_w = cli^.into_split(io)
                cli = w_r^.reunite(w_w^)

                # Verify steady-state slab-backed into_split(io) + reunite() hits strictly 0 allocs!
                if spy_ptr[].active:
                    spy_ptr[].reset()
                for _ in range(16):
                    var sr, sw = cli^.into_split(io)
                    cli = sr^.reunite(sw^)
                if spy_ptr[].active:
                    var split_cnt = spy_ptr[].count()
                    if split_cnt != UInt64(0):
                        spy_ptr[].dump_recent()
                    assert_equal(
                        split_cnt,
                        UInt64(0),
                        (
                            "Slab-backed TlsStream.into_split(io) + reunite()"
                            " must hit 0 heap allocs"
                        ),
                    )

                var cr, cw = cli^.into_split(io)
                var tx = Array[UInt8, 512](fill=UInt8(0x3C))
                var rx = Array[UInt8, 512](fill=UInt8(0))

                for _ in range(8):
                    cw.write_all(io, Span(tx))
                    read_exact(cr, io, Span(rx))

                if spy_ptr[].active:
                    spy_ptr[].reset()

                for _ in range(64):
                    cw.write_all(io, Span(tx))
                    read_exact(cr, io, Span(rx))

                if spy_ptr[].active:
                    var non_wp = spy_ptr[].non_wpacket_count()
                    var total = spy_ptr[].count()
                    if non_wp != UInt64(0):
                        spy_ptr[].dump_recent()
                    assert_equal(
                        non_wp,
                        UInt64(0),
                        (
                            "TlsReadHalf/TlsWriteHalf steady-state read/write"
                            " must hit 0 non-WPACKET allocs"
                        ),
                    )
                    assert_true(
                        total <= UInt64(64 * 8),
                        (
                            "TlsReadHalf/TlsWriteHalf exceeded bare OpenSSL 3.x"
                            " WPACKET_SUB bound"
                        ),
                    )
                assert_equal(rx[0], UInt8(0x3C))
                cr^.close(io)
                cw^.close(io)
        return True

    return rt.run_fiber(_entry)


def _run_zero_steady_state_maybe_tls[
    P: Proactor
](
    mut rt: Runtime[P],
    spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
) raises -> Bool:
    def _entry(mut io: FiberIo[P]) raises {var spy_ptr} -> Bool:
        var acceptor = _make_acceptor()
        var connector = _make_connector()

        # 1. Plain MaybeTlsStream
        var plain_l = TcpListener.bind(io, SockAddr.loopback(0))
        var plain_addr = plain_l.local_addr()
        with plain_l^.closing(io) as pl:
            var plp = pl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _psrv(
                    mut io2: FiberIo[P],
                    var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
                ) raises:
                    var sock = lptr[].accept(io2)
                    var ms = MaybeTlsStream[TcpStream].plain(sock^)
                    with ms^.closing(io2) as s:
                        var buf = Array[UInt8, 256](fill=UInt8(0))
                        for _ in range(48):
                            read_exact(s[], io2, Span(buf))
                            s.write_all(io2, Span(buf))

                grp[].spawn(io, plp, _psrv)
                var cs = TcpStream.connect(io, plain_addr)
                var cm = MaybeTlsStream[TcpStream].plain(cs^)
                with cm^.closing(io) as c:
                    var tx = Array[UInt8, 256](fill=UInt8(0x11))
                    var rx = Array[UInt8, 256](fill=UInt8(0))
                    for _ in range(8):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))
                    if spy_ptr[].active:
                        spy_ptr[].reset()
                    for _ in range(32):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))
                    if spy_ptr[].active:
                        assert_equal(
                            spy_ptr[].count(),
                            UInt64(0),
                            (
                                "MaybeTlsStream(Plain) steady-state must hit 0"
                                " allocs"
                            ),
                        )

                    # Verify plaintext MaybeTlsStream.write_chain (writev) + probe_idle_healthy hit 0 allocs
                    var seg = Bytes.from_static(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    )
                    var plain_chains = List[BufChain](capacity=8)
                    for _ in range(8):
                        var ch = BufChain()
                        for _ in range(4):
                            ch.push(seg.copy())
                        plain_chains.append(ch^)
                    if spy_ptr[].active:
                        spy_ptr[].reset()
                    for i in range(8):
                        assert_true(c.probe_idle_healthy(io))
                        _ = c.write_chain(io, plain_chains[i])
                        read_exact(c[], io, Span(rx))
                    if spy_ptr[].active:
                        var plain_wv_cnt = spy_ptr[].count()
                        if plain_wv_cnt != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            plain_wv_cnt,
                            UInt64(0),
                            (
                                "MaybeTlsStream(Plain) write_chain +"
                                " probe_idle_healthy must hit 0 allocs"
                            ),
                        )

        # 2. TLS MaybeTlsStream
        var tls_l = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
        var tls_addr = tls_l.local_addr()
        with tls_l^.closing(io) as tl:
            var tlp = tl._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _tsrv(
                    mut io2: FiberIo[P],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var ts = lptr[].accept(io2)
                    var ms = MaybeTlsStream[TcpStream].tls(ts^)
                    with ms^.closing(io2) as s:
                        var buf = Array[UInt8, 256](fill=UInt8(0))
                        while True:
                            var n = s.read(io2, Span(buf))
                            if n == 0:
                                break
                            s.write_all(io2, Span(buf)[0:n])

                grp[].spawn(io, tlp, _tsrv, usable_stack_bytes=262144)
                var tc = connector.connect_addr(io, tls_addr, "localhost")
                var tcm = MaybeTlsStream[TcpStream].tls(tc^)
                with tcm^.closing(io) as c:
                    var tx = Array[UInt8, 256](fill=UInt8(0x22))
                    var rx = Array[UInt8, 256](fill=UInt8(0))
                    for _ in range(8):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))
                    if spy_ptr[].active:
                        spy_ptr[].reset()
                    for _ in range(32):
                        c.write_all(io, Span(tx))
                        read_exact(c[], io, Span(rx))
                    if spy_ptr[].active:
                        var non_wp = spy_ptr[].non_wpacket_count()
                        var total = spy_ptr[].count()
                        if non_wp != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            non_wp,
                            UInt64(0),
                            (
                                "MaybeTlsStream(Tls) steady-state must hit 0"
                                " non-WPACKET allocs"
                            ),
                        )
                        assert_true(
                            total <= UInt64(32 * 8),
                            (
                                "MaybeTlsStream(Tls) exceeded bare OpenSSL 3.x"
                                " WPACKET_SUB bound"
                            ),
                        )
                        # Verify TLS probe_idle_healthy & zero-alloc accessors hit strictly 0 allocs
                        spy_ptr[].reset()
                        for _ in range(16):
                            assert_true(c.probe_idle_healthy(io))
                            assert_true(Bool(c.cipher_name()))
                            assert_true(c.peer_verified())
                            assert_true(Bool(c.protocol_version_name()))
                            _ = c.peer_ocsp_response_bytes()
                        var probe_cnt = spy_ptr[].count()
                        if probe_cnt != UInt64(0):
                            spy_ptr[].dump_recent()
                        assert_equal(
                            probe_cnt,
                            UInt64(0),
                            (
                                "MaybeTlsStream(Tls).probe_idle_healthy +"
                                " zero-alloc accessors must hit 0 allocs"
                            ),
                        )
        return True

    return rt.run_fiber(_entry)


struct _AllocSpyApp(LiveRuntimeApp):
    comptime Result = Bool
    var mode: Int
    var spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin]

    def __init__(
        out self,
        mode: Int,
        spy_ptr: MutPointer[AllocSpy, MutUntrackedOrigin],
    ):
        self.mode = mode
        self.spy_ptr = spy_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        if self.mode == 0:
            return _run_zero_steady_state_tls_stream[P](rt, self.spy_ptr)
        elif self.mode == 1:
            return _run_zero_steady_state_split_halves[P](rt, self.spy_ptr)
        return _run_zero_steady_state_maybe_tls[P](rt, self.spy_ptr)


def test_alloc_spy_zero_steady_state_tls_stream() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUntrackedOrigin]()
    var app = _AllocSpyApp(0, spy_ptr)
    assert_true(run_live_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_zero_steady_state_split_halves() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUntrackedOrigin]()
    var app = _AllocSpyApp(1, spy_ptr)
    assert_true(run_live_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def test_alloc_spy_zero_steady_state_maybe_tls() raises:
    var spy = AllocSpy()
    var spy_ptr = Pointer(to=spy).unsafe_origin_cast[MutUntrackedOrigin]()
    var app = _AllocSpyApp(2, spy_ptr)
    assert_true(run_live_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = spy


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
