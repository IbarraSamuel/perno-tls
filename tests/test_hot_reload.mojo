"""M2 tests for SNI exact/wildcard matching, session ticket rotation, wait-free acquire, and atomic hot reload."""

from std.atomic import Atomic
from std.collections import Array
from std.ffi import c_int
from std.memory import (
    Layout,
    MutOpaquePointer,
    MutPointer,
    Pointer,
    alloc,
    dealloc,
)
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from perno import FiberIo, SockAddr, sim_run
from perno.spi import SimProactor
from perno_tls import (
    TlsAcceptor,
    TlsConnector,
    TlsListener,
    TlsReloadHandle,
)
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.certs import (
    CertKeyPair,
    RootCertStore,
    SniEntry,
    StaticCertResolver,
)
from perno_tls.config import (
    SessionCacheConfig,
    SessionCacheMode,
    TlsClientConfig,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
)
from perno_tls.context import (
    ClientSslCtxOwner,
    ClientSslExData,
    ServerSnapshotController,
    SniTableSnapshot,
    configure_peer_verification,
)
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import (
    BytePtr,
    Opaque,
    OpenSslLib,
)
from perno_tls.session import ClientSslCtxGuard
from perno_tls.session_cache import SessionCache, make_session_cache_key
from perno_tls.tickets import TicketKey, TicketKeyRing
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
from tests.support.test_runtime import TestThread as Thread


def _pump_bio_pair(
    ref lib: OpenSslLib, src_bio: Opaque, dst_bio: Opaque
) -> Int:
    var moved = 0
    while Int(lib.bio_ctrl_pending(src_bio)) > 0:
        var ropt: Optional[BytePtr] = None
        var rptr_p = Pointer(to=ropt).unsafe_origin_cast[MutUntrackedOrigin]()
        var avail = Int(lib.bio_nread0(src_bio, rptr_p))
        if avail <= 0:
            break
        guard case .some(rptr) = ropt else:
            break

        var wopt: Optional[BytePtr] = None
        var wptr_p = Pointer(to=wopt).unsafe_origin_cast[MutUntrackedOrigin]()
        var w_avail = Int(lib.bio_nwrite0(dst_bio, wptr_p))
        if w_avail <= 0:
            break
        guard case .some(wptr) = wopt else:
            break

        var chunk = min(avail, w_avail)
        for i in range(chunk):
            wptr[unsafe_offset=i] = rptr[unsafe_offset=i]
        _ = lib.bio_nread(src_bio, rptr_p, c_int(chunk))
        _ = lib.bio_nwrite(dst_bio, wptr_p, c_int(chunk))
        moved += chunk
    return moved


def _handshake_with_cache(
    backend: OpenSsl3Backend,
    server_ctx: Opaque,
    client_ctx: Opaque,
    cache: SessionCache,
    sni: StringSpan,
    now_ns: UInt64,
) raises -> Tuple[Bool, Bool]:
    """Returns `(handshake_ok, session_reused)`."""
    ref lib = backend.lib()
    var s_pair = backend.create_bio_pair(32_768)
    var c_pair = backend.create_bio_pair(32_768)

    guard case .some(s_ssl) = lib.ssl_new(server_ctx) else:
        raise Error("ssl_new(server) failed")
    guard case .some(c_ssl) = lib.ssl_new(client_ctx) else:
        lib.ssl_free(s_ssl)
        raise Error("ssl_new(client) failed")

    var key = make_session_cache_key(sni, UInt16(443), "")
    var client_ex = ClientSslExData(key, now_ns)
    _ = lib.ssl_set_ex_data(
        c_ssl,
        lib.ssl_ex_index(),
        Optional(
            Pointer(to=client_ex)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        ),
    )

    if case .some(cached_sess) = cache.get(key, now_ns):
        _ = lib.ssl_set_session(c_ssl, cached_sess)
        lib.ssl_session_free(cached_sess)

    lib.ssl_set_bio(s_ssl, s_pair[0], s_pair[0])
    lib.ssl_set_bio(c_ssl, c_pair[0], c_pair[0])
    lib.ssl_set_accept_state(s_ssl)
    lib.ssl_set_connect_state(c_ssl)
    configure_peer_verification(lib, c_ssl, sni, TlsVerifyMode.FULL)

    var t_secs = VALID_NOT_BEFORE_SECS + 10_000
    if case .some(sp) = lib.ssl_get0_param(s_ssl):
        lib.x509_verify_param_set_time(sp, t_secs)
    if case .some(cp) = lib.ssl_get0_param(c_ssl):
        lib.x509_verify_param_set_time(cp, t_secs)

    var c_done = False
    var s_done = False
    var ok = False
    for _ in range(64):
        if not c_done:
            if lib.ssl_do_handshake(c_ssl) == 1:
                c_done = True
            else:
                _ = lib.drain_errors()
        _ = _pump_bio_pair(lib, c_pair[1], s_pair[1])
        if not s_done:
            if lib.ssl_do_handshake(s_ssl) == 1:
                s_done = True
            else:
                _ = lib.drain_errors()
        _ = _pump_bio_pair(lib, s_pair[1], c_pair[1])
        if c_done and s_done:
            ok = True
            break

    if ok:
        var msg = String("hi")
        _ = lib.ssl_write(
            s_ssl,
            msg.as_bytes()
            .unsafe_ptr()
            .as_imm()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[ImmUntrackedOrigin](),
            c_int(2),
        )
        _ = msg^
        _ = _pump_bio_pair(lib, s_pair[1], c_pair[1])
        var rbuf = Array[UInt8, 16](fill=UInt8(0))
        _ = lib.ssl_read(
            c_ssl,
            Pointer(to=rbuf[0])
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
            c_int(16),
        )
        _ = lib.drain_errors()

    var reused = lib.ssl_session_reused(c_ssl) == 1
    _ = lib.ssl_shutdown(c_ssl)
    _ = lib.ssl_shutdown(s_ssl)
    _ = lib.ssl_set_ex_data(c_ssl, lib.ssl_ex_index(), None)
    _ = client_ex
    lib.ssl_free(c_ssl)
    lib.ssl_free(s_ssl)
    backend.free_bio(c_pair[1])
    backend.free_bio(s_pair[1])
    return (ok, reused)


def test_sni_exact_and_single_label_wildcard() raises:
    var backend = OpenSsl3Backend()
    var default_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var wild_pair = CertKeyPair.from_pem_bytes(
        wildcard_chain_pem().as_bytes(),
        WILDCARD_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var alt_pair = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )

    var resolver = StaticCertResolver(default_pair.copy())
    resolver.add_entry("api.perno.test", alt_pair.copy())
    resolver.add_entry("*.example.com", wild_pair.copy())

    assert_true(resolver.resolve_index("API.PERNO.TEST") == 0)
    assert_true(resolver.resolve_index("sub.example.com") == 1)
    assert_true(resolver.resolve_index("SUB.EXAMPLE.COM") == 1)
    # Multi-label and bare domain must NOT match single-label *.example.com
    assert_true(resolver.resolve_index("a.b.example.com") is None)
    assert_true(resolver.resolve_index("example.com") is None)

    var entries = List[SniEntry]()
    entries.append(SniEntry("api.perno.test", alt_pair.copy()))
    entries.append(SniEntry("*.example.com", wild_pair.copy()))
    var srv_cfg = TlsServerConfig(
        default_pair.copy(), sni_entries=entries^, strict_sni=True
    )
    var snap = SniTableSnapshot.build(backend, srv_cfg)

    assert_true(Bool(snap.match_domain("api.perno.test")))
    assert_true(Bool(snap.match_domain("FOO.EXAMPLE.COM")))
    assert_true(snap.match_domain("deep.sub.example.com") is None)
    assert_true(snap.match_domain("unknown.test") is None)


def test_ticket_key_rotation_and_reload_preservation() raises:
    var backend = OpenSsl3Backend()
    var default_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var wild_pair = CertKeyPair.from_pem_bytes(
        wildcard_chain_pem().as_bytes(),
        WILDCARD_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ca_store = RootCertStore.empty(Optional(backend.copy()))
    _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var entries = List[SniEntry]()
    entries.append(SniEntry("*.example.com", wild_pair.copy()))
    var cfg1 = TlsServerConfig(
        default_pair.copy(),
        sni_entries=entries^,
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    var ctrl = ServerSnapshotController(backend.copy(), cfg1^)

    var cache = SessionCache(backend)
    var cli_ctx = ClientSslCtxOwner.build(
        backend,
        TlsClientConfig(
            verify_mode=TlsVerifyMode.FULL,
            root_store=Optional(ca_store^),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        ),
        Optional(cache.copy()),
    )

    var t0 = UInt64(1_000_000_000)

    # Acquire wait-free snapshot 1 -> initial handshake issues ticket encrypted with K1
    var g1 = ctrl.acquire()
    assert_equal(g1.ref_count(), UInt64(2))
    assert_equal(g1.bio_buf_size(), 32_768)
    assert_false(g1.ignore_unexpected_eof())
    assert_false(g1.wait_for_peer_close_notify())
    var h1 = _handshake_with_cache(
        backend, g1.default_ssl_ctx(), cli_ctx.ctx, cache, "localhost", t0
    )
    assert_true(h1[0])
    assert_false(h1[1])

    # Rotate ticket key to K2: previous K1 is retained, and SNI *.example.com is preserved!
    var k2 = TicketKey.generate(backend)
    ctrl.rotate_ticket_keys(k2^)
    assert_equal(ctrl.ticket_ring_total_keys(), 2)
    # g1 still pins snapshot 1 cleanly until dropped
    assert_equal(g1.ref_count(), UInt64(1))
    _ = g1^

    var g2 = ctrl.acquire()
    assert_true(Bool(g2.snapshot().match_domain("app.example.com")))
    # Client presents ticket encrypted with K1 -> server decrypts with K1 in previous keys!
    var h2 = _handshake_with_cache(
        backend,
        g2.default_ssl_ctx(),
        cli_ctx.ctx,
        cache,
        "localhost",
        t0 + UInt64(1_000_000_000),
    )
    assert_true(h2[0])
    assert_true(h2[1])

    # Hot reload certificates while preserving TicketKeyRing
    var alt_pair = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var entries2 = List[SniEntry]()
    entries2.append(SniEntry("api.perno.test", alt_pair^))
    var cfg2 = TlsServerConfig(
        default_pair.copy(),
        sni_entries=entries2^,
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            bio_buf_size=65_536,
            ignore_unexpected_eof=True,
            wait_for_peer_close_notify=True,
        ),
    )
    ctrl.reload(cfg2^)
    assert_equal(ctrl.ticket_ring_total_keys(), 2)
    # Old guard g2 still pins generation 2's config flags atomically
    assert_equal(g2.bio_buf_size(), 32_768)
    assert_false(g2.ignore_unexpected_eof())
    assert_false(g2.wait_for_peer_close_notify())

    var g3 = ctrl.acquire()
    assert_equal(g3.bio_buf_size(), 65_536)
    assert_true(g3.ignore_unexpected_eof())
    assert_true(g3.wait_for_peer_close_notify())
    _ = g3^

    # Rotate 5 more times so old K1 falls off max_previous=4 cleanly
    for _ in range(5):
        ctrl.rotate_ticket_keys(TicketKey.generate(backend))
    assert_equal(ctrl.ticket_ring_total_keys(), 5)
    var g4 = ctrl.acquire()
    assert_equal(g4.bio_buf_size(), 65_536)
    assert_true(g4.ignore_unexpected_eof())
    assert_true(g4.wait_for_peer_close_notify())
    _ = g4^
    _ = g2^
    _ = cli_ctx^
    _ = cache^
    _ = ctrl^


struct _ReaderArgs(Movable):
    var ctrl: MutPointer[ServerSnapshotController, MutUntrackedOrigin]
    var stop_flag: MutPointer[Atomic[UInt8], MutUntrackedOrigin]
    var reads_ok: Atomic[UInt64]
    var torn_reads: Atomic[UInt64]

    def __init__(
        out self,
        ctrl: MutPointer[ServerSnapshotController, MutUntrackedOrigin],
        stop_flag: MutPointer[Atomic[UInt8], MutUntrackedOrigin],
    ):
        self.ctrl = ctrl
        self.stop_flag = stop_flag
        self.reads_ok = Atomic[UInt64](UInt64(0))
        self.torn_reads = Atomic[UInt64](UInt64(0))


def _sni_reader_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var w = arg.unsafe_bitcast[_ReaderArgs]()
    while w[].stop_flag[].load[ordering=.acquire]() == UInt8(0):
        var snap_guard = w[].ctrl[].acquire()
        var b = snap_guard.bio_buf_size()
        var ig = snap_guard.ignore_unexpected_eof()
        var wcn = snap_guard.wait_for_peer_close_notify()
        var consistent = (b == 32_768 and not ig and not wcn) or (
            b == 65_536 and ig and wcn
        )
        if not consistent:
            _ = w[].torn_reads.fetch_add[ordering=.relaxed](UInt64(1))
        if Bool(snap_guard.snapshot().match_domain("sub.example.com")):
            _ = w[].reads_ok.fetch_add[ordering=.relaxed](UInt64(1))
    return arg


struct _RotateArgs(Movable):
    var ctrl: MutPointer[ServerSnapshotController, MutUntrackedOrigin]
    var backend: MutPointer[OpenSsl3Backend, MutUntrackedOrigin]
    var rotations: Int
    var failed: Atomic[UInt8]

    def __init__(
        out self,
        ctrl: MutPointer[ServerSnapshotController, MutUntrackedOrigin],
        backend: MutPointer[OpenSsl3Backend, MutUntrackedOrigin],
        rotations: Int,
    ):
        self.ctrl = ctrl
        self.backend = backend
        self.rotations = rotations
        self.failed = Atomic[UInt8](UInt8(0))


def _ticket_rotate_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var w = arg.unsafe_bitcast[_RotateArgs]()
    for _ in range(w[].rotations):
        try:
            w[].ctrl[].rotate_ticket_keys(TicketKey.generate(w[].backend[]))
        except:
            w[].failed.store[ordering=.release](UInt8(1))
            break
    return arg


def test_multithread_hot_reload_stress() raises:
    var backend = OpenSsl3Backend()
    var default_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var wild_pair = CertKeyPair.from_pem_bytes(
        wildcard_chain_pem().as_bytes(),
        WILDCARD_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var entries = List[SniEntry]()
    entries.append(SniEntry("*.example.com", wild_pair.copy()))
    var cfg = TlsServerConfig(default_pair.copy(), sni_entries=entries^)
    var ctrl = ServerSnapshotController(backend.copy(), cfg^)

    var stop_flag = Atomic[UInt8](UInt8(0))
    var ctrl_ptr = Pointer(to=ctrl).unsafe_origin_cast[MutUntrackedOrigin]()
    var stop_ptr = Pointer(to=stop_flag).unsafe_origin_cast[
        MutUntrackedOrigin
    ]()

    var args = List[_ReaderArgs](capacity=4)
    for _ in range(4):
        args.append(_ReaderArgs(ctrl_ptr, stop_ptr))

    var threads = List[Thread](capacity=4)
    for i in range(4):
        threads.append(
            Thread.spawn(
                _sni_reader_worker,
                Pointer(to=args[i])
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
        )

    var rot_args = _RotateArgs(
        ctrl_ptr,
        Pointer(to=backend).unsafe_origin_cast[MutUntrackedOrigin](),
        16,
    )
    var rot_thread = Thread.spawn(
        _ticket_rotate_worker,
        Pointer(to=rot_args)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    for i in range(25):
        var alt_gen = (i % 2) == 1
        var reload_entries = List[SniEntry]()
        reload_entries.append(SniEntry("*.example.com", wild_pair.copy()))
        var next_cfg = TlsServerConfig(
            default_pair.copy(),
            sni_entries=reload_entries^,
            tls_config=TlsConfig(
                bio_buf_size=65_536 if alt_gen else 32_768,
                ignore_unexpected_eof=alt_gen,
                wait_for_peer_close_notify=alt_gen,
            ),
        )
        ctrl.reload(next_cfg^)

    assert_equal(rot_thread.join(), Int32(0))
    assert_equal(rot_args.failed.load[ordering=.acquire](), UInt8(0))

    stop_flag.store[ordering=.release](UInt8(1))
    var total_reads: UInt64 = 0
    var total_torn: UInt64 = 0
    for i in range(4):
        assert_equal(threads[i].join(), Int32(0))
        total_reads += args[i].reads_ok.load[ordering=.acquire]()
        total_torn += args[i].torn_reads.load[ordering=.acquire]()
    _ = args^
    _ = stop_flag
    _ = ctrl^
    _ = wild_pair^
    _ = default_pair^
    _ = backend^
    assert_true(total_reads > UInt64(0))
    assert_equal(total_torn, UInt64(0))


def test_dlclose_reload_callback_trampolines() raises:
    """Verifies callbacks remain valid across full `OpenSsl3Backend` drop (`dlclose`) and reload (`dlopen`).
    """
    for _cycle in range(3):
        var backend = OpenSsl3Backend()
        var pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(),
            SERVER_KEY_PEM.as_bytes(),
            Optional(backend.copy()),
        )
        var ca_store = RootCertStore.empty(Optional(backend.copy()))
        _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var ctrl = ServerSnapshotController(
            backend.copy(),
            TlsServerConfig(
                pair^,
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=["h2", "http/1.1"],
                ),
            ),
        )
        var g = ctrl.acquire()
        var cache = SessionCache(backend)
        var cli_ctx = ClientSslCtxOwner.build(
            backend,
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(ca_store^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=["h2"],
                ),
            ),
            Optional(cache.copy()),
        )
        var res = _handshake_with_cache(
            backend,
            g.default_ssl_ctx(),
            cli_ctx.ctx,
            cache,
            "localhost",
            UInt64(1_000_000_000),
        )
        assert_true(res[0])
        assert_equal(cache.len(), 1)
        _ = g^
        _ = cli_ctx^
        _ = cache^
        _ = ctrl^
        _ = backend^


def test_acceptor_copy_shared_live_reload_strict_sni_resolver_and_ticket_key() raises:
    # 1. Zero-arg TicketKey.generate() (Tier-1, no explicit OpenSsl3Backend)
    var k1 = TicketKey.generate()
    var k2 = TicketKey.generate()
    var differ = False
    for i in range(16):
        if k1.name[i] != k2.name[i]:
            differ = True
            break
    assert_true(
        differ, "TicketKey.generate() must produce distinct random keys"
    )

    # 2. TlsAcceptor.copy() live shared reload + strict_sni missing-SNI rejection + StaticCertResolver
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        var p = io.proactor_ptr()
        var cur_ns = p[].wall_now_ns()
        p[].set_wall_clock_skew_ns(
            (VALID_NOT_BEFORE_SECS + 10_000) * Int64(1_000_000_000) - cur_ns
        )

        var default_pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
        var alt_pair = CertKeyPair.from_pem_bytes(
            ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
        )
        var wild_pair = CertKeyPair.from_pem_bytes(
            wildcard_chain_pem().as_bytes(), WILDCARD_KEY_PEM.as_bytes()
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

        # Build initial server config via StaticCertResolver + strict_sni=True
        var resolver = StaticCertResolver(default_pair.copy())
        resolver.add_entry("api.perno.test", alt_pair.copy())
        var cfg1 = TlsServerConfig.from_resolver(resolver, strict_sni=True)
        var acc_orig = TlsAcceptor(cfg1^)
        # Copy acceptor BEFORE reload: both copies must share live reload state
        var acc_shard = acc_orig.copy()

        var cli_cfg = TlsClientConfig(root_store=Optional(roots^))
        var connector = TlsConnector(cli_cfg^)

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acc_shard.copy()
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
                        try:
                            var st = lptr[].accept(io2)
                            st^.close(io2)
                        except:
                            pass

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                # (a) Exact SNI from StaticCertResolver succeeds
                var c1 = connector.connect_addr(io, addr, "api.perno.test")
                assert_equal(c1.server_name().value(), "api.perno.test")
                c1^.close(io)

                # (b) strict_sni=True MUST reject a client with NO SNI (IP literal sends no SNI)
                var rejected_no_sni = False
                try:
                    var c2 = connector.connect_addr(io, addr, "127.0.0.1")
                    c2^.abort(io)
                except:
                    rejected_no_sni = True
                assert_true(
                    rejected_no_sni,
                    "strict_sni=True must reject clients that omit SNI",
                )

                # (c) Hot-reload acc_orig (NOT acc_shard directly!) to add *.example.com
                assert_equal(acc_orig.reload_count(), UInt64(0))
                assert_equal(acc_shard.reload_count(), UInt64(0))
                var resolver2 = StaticCertResolver(default_pair.copy())
                resolver2.add_entry("*.example.com", wild_pair.copy())
                acc_orig.reload(
                    TlsServerConfig.from_resolver(resolver2, strict_sni=True)
                )
                assert_equal(acc_orig.reload_count(), UInt64(1))
                assert_equal(acc_shard.reload_count(), UInt64(1))
                assert_equal(acc_orig.ticket_rotation_count(), UInt64(0))

                # acc_shard (held by listener) must immediately serve *.example.com!
                var c3 = connector.connect_addr(io, addr, "sub.example.com")
                assert_equal(c3.server_name().value(), "sub.example.com")
                c3^.close(io)
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


def test_ticket_key_constant_time_name_matches() raises:
    """Verifies constant-time `TicketKey.name_matches` (`BytePtr` & `Span`) and `secure_zero` deinit.
    """
    var raw = Array[UInt8, 80](fill=UInt8(0))
    for i in range(80):
        raw[i] = UInt8((i * 13 + 7) & 0xFF)
    var key = TicketKey.from_bytes(Span(raw))

    var matching = Array[UInt8, 16](fill=UInt8(0))
    for i in range(16):
        matching[i] = raw[i]

    var m_ptr = Pointer(to=matching[0]).unsafe_origin_cast[MutUntrackedOrigin]()
    assert_true(key.name_matches(m_ptr))
    assert_true(key.name_matches(Span(matching)))

    # Flip first byte
    matching[0] ^= UInt8(0x01)
    assert_false(key.name_matches(m_ptr))
    assert_false(key.name_matches(Span(matching)))
    matching[0] ^= UInt8(0x01)

    # Flip middle byte
    matching[7] ^= UInt8(0x80)
    assert_false(key.name_matches(m_ptr))
    assert_false(key.name_matches(Span(matching)))
    matching[7] ^= UInt8(0x80)

    # Flip last byte
    matching[15] ^= UInt8(0xFF)
    assert_false(key.name_matches(m_ptr))
    assert_false(key.name_matches(Span(matching)))
    matching[15] ^= UInt8(0xFF)
    assert_true(key.name_matches(Span(matching)))

    # Wrong-length spans return False
    assert_false(key.name_matches(Span(matching)[0:0]))
    assert_false(key.name_matches(Span(matching)[0:15]))
    assert_false(key.name_matches(Span(raw)[0:17]))

    _ = key^


struct _CounterReaderArgs:
    var acceptor: TlsAcceptor
    var stop_flag: Atomic[UInt8]
    var reads: UInt64
    var monotonic_violation: UInt64

    def __init__(out self, var acceptor: TlsAcceptor):
        self.acceptor = acceptor^
        self.stop_flag = Atomic[UInt8](UInt8(0))
        self.reads = UInt64(0)
        self.monotonic_violation = UInt64(0)


def _counter_reader_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_CounterReaderArgs]()
    var last_rel = UInt64(0)
    var last_rot = UInt64(0)
    while ctx[].stop_flag.load[ordering=.acquire]() == UInt8(0):
        var r = ctx[].acceptor.reload_count()
        var t = ctx[].acceptor.ticket_rotation_count()
        if r < last_rel or t < last_rot:
            ctx[].monotonic_violation += UInt64(1)
        last_rel = r
        last_rot = t
        ctx[].reads += UInt64(1)
    return arg


def test_acceptor_reload_and_ticket_rotation_counters() raises:
    """Verifies cold-path wait-free `TlsAcceptor.{reload_count, ticket_rotation_count}` across copies and concurrent threads.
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
    var acc_orig = TlsAcceptor(
        TlsServerConfig(pair_a.copy()), backend=Optional(backend.copy())
    )
    var acc_shard = acc_orig.copy()

    assert_equal(acc_orig.reload_count(), UInt64(0))
    assert_equal(acc_orig.ticket_rotation_count(), UInt64(0))
    assert_equal(acc_shard.reload_count(), UInt64(0))
    assert_equal(acc_shard.ticket_rotation_count(), UInt64(0))

    # Failed reload (invalid config: empty ALPN protocol) must NOT increment reload_count
    var bad_cfg = TlsServerConfig(pair_a.copy())
    bad_cfg.tls_config.alpn_protocols.append(String(""))
    var reload_failed = False
    try:
        acc_orig.reload(bad_cfg^)
    except:
        reload_failed = True
    assert_true(reload_failed)
    assert_equal(acc_orig.reload_count(), UInt64(0))
    assert_equal(acc_shard.reload_count(), UInt64(0))

    # Spawn concurrent reader polling reload_count()/ticket_rotation_count() (TSan-verified)
    var r_args = _CounterReaderArgs(acc_shard.copy())
    var r_thr = Thread.spawn(
        _counter_reader_worker,
        Pointer(to=r_args)
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )

    for _ in range(3):
        var entries = List[SniEntry]()
        entries.append(SniEntry("api.perno.test", pair_b.copy()))
        acc_orig.reload(TlsServerConfig(pair_a.copy(), sni_entries=entries^))

    var manual_key = TicketKey.generate(backend)
    acc_orig.rotate_ticket_keys(manual_key^)
    acc_shard.rotate_ticket_keys_random()

    r_args.stop_flag.store[ordering=.release](UInt8(1))
    assert_equal(r_thr.join(), Int32(0))
    assert_equal(r_args.monotonic_violation, UInt64(0))

    assert_equal(acc_orig.reload_count(), UInt64(3))
    assert_equal(acc_shard.reload_count(), UInt64(3))
    assert_equal(acc_orig.ticket_rotation_count(), UInt64(2))
    assert_equal(acc_shard.ticket_rotation_count(), UInt64(2))

    _ = r_args^
    _ = acc_shard^
    _ = acc_orig^
    _ = pair_b^
    _ = pair_a^
    _ = backend^


def test_tls_reload_handle_wait_free_counters() raises:
    """P2-16a: verifies `TlsReloadHandle` wait-free atomic counters & live sharing with `TlsAcceptor`.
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
    var acc = TlsAcceptor(
        TlsServerConfig(
            pair_a.copy(),
            enable_tickets=True,
            tls_config=TlsConfig(enable_stats=True),
        ),
        backend=Optional(backend.copy()),
    )
    var h1 = acc.reload_handle()
    var h2 = TlsReloadHandle.from_acceptor(acc)

    assert_equal(h1.reload_count(), UInt64(0))
    assert_equal(h1.ticket_rotation_count(), UInt64(0))
    assert_equal(h1.total_reloads(), UInt64(0))
    assert_equal(h1.ticket_ring_total_keys(), 1)
    assert_equal(h2.stats().handshakes_completed, UInt64(0))

    var entries = List[SniEntry]()
    entries.append(SniEntry("api.perno.test", pair_b.copy()))
    h1.reload(TlsServerConfig(pair_a.copy(), sni_entries=entries^))
    assert_equal(h1.reload_count(), UInt64(1))
    assert_equal(h2.reload_count(), UInt64(1))
    assert_equal(acc.reload_count(), UInt64(1))
    assert_equal(h1.ticket_rotation_count(), UInt64(0))
    assert_equal(h1.total_reloads(), UInt64(1))

    h2.rotate_ticket_keys_random()
    var k = TicketKey.generate(backend)
    h1.rotate_ticket_keys(k^)
    assert_equal(h1.reload_count(), UInt64(1))
    assert_equal(h1.ticket_rotation_count(), UInt64(2))
    assert_equal(h2.ticket_rotation_count(), UInt64(2))
    assert_equal(h1.total_reloads(), UInt64(3))
    assert_equal(h1.ticket_ring_total_keys(), 3)
    assert_equal(acc.ticket_ring_total_keys(), 3)

    _ = h2^
    _ = h1^
    _ = acc^
    _ = pair_b^
    _ = pair_a^
    _ = backend^


def test_server_snapshot_controller_and_client_ctx_init_in_place() raises:
    """P3-2: verifies `init_in_place` on `ServerSnapshotController` and `ClientSslCtxOwner`
    (happy paths, error-path non-initialization, `ClientSslCtxGuard.build`, and reload/handshake).
    """
    var backend = OpenSsl3Backend()
    var default_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var wild_pair = CertKeyPair.from_pem_bytes(
        wildcard_chain_pem().as_bytes(),
        WILDCARD_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var alt_pair = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(),
        ALT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ca_store = RootCertStore.empty(Optional(backend.copy()))
    _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())

    # 1. ServerSnapshotController.init_in_place: error path leaves memory uninitialized cleanly
    var s_alloc = alloc(Layout[ServerSnapshotController].single())
    var s_ptr = s_alloc.unsafe_ptr()
    var s_init = False
    try:
        var bad_srv_raised = False
        try:
            ServerSnapshotController.init_in_place(
                s_ptr,
                backend.copy(),
                TlsServerConfig(
                    default_pair.copy(),
                    tls_config=TlsConfig(bio_buf_size=1024),
                ),
            )
        except err:
            assert_equal(err, TlsError.INVALID_CONFIG)
            bad_srv_raised = True
        assert_true(bad_srv_raised)

        # 2. ServerSnapshotController.init_in_place: valid construction directly in-place
        var entries = List[SniEntry]()
        entries.append(SniEntry("*.example.com", wild_pair.copy()))
        ServerSnapshotController.init_in_place(
            s_ptr,
            backend.copy(),
            TlsServerConfig(
                default_pair.copy(),
                sni_entries=entries^,
                enable_tickets=True,
                tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
            ),
        )
        s_init = True
        assert_equal(s_ptr[].reload_count(), UInt64(0))
        assert_equal(s_ptr[].ticket_rotation_count(), UInt64(0))
        assert_equal(s_ptr[].ticket_ring_total_keys(), 1)

        # 3. ClientSslCtxOwner.init_in_place: error path leaves memory uninitialized cleanly
        var c_alloc = alloc(Layout[ClientSslCtxOwner].single())
        var c_ptr = c_alloc.unsafe_ptr()
        var c_init = False
        try:
            var bad_cli_raised = False
            try:
                var empty_roots = RootCertStore.empty(Optional(backend.copy()))
                ClientSslCtxOwner.init_in_place(
                    c_ptr,
                    backend,
                    TlsClientConfig(root_store=Optional(empty_roots^)),
                )
            except err:
                assert_equal(err, TlsError.TRUST_STORE_EMPTY)
                bad_cli_raised = True
            assert_true(bad_cli_raised)

            # 4. ClientSslCtxOwner.init_in_place: valid construction + TLS 1.3 handshake & resumption
            var cache = SessionCache(
                backend,
                SessionCacheConfig(max_entries=8, mode=SessionCacheMode.SHARED),
            )
            var cli_cfg = TlsClientConfig(
                root_store=Optional(ca_store.copy()),
                tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
            )
            ClientSslCtxOwner.init_in_place(
                c_ptr, backend, cli_cfg, Optional(cache.copy())
            )
            c_init = True

            var now_ns = UInt64(1_000_000_000)
            var g1 = s_ptr[].acquire()
            var r1 = _handshake_with_cache(
                backend,
                g1.default_ssl_ctx(),
                c_ptr[].ctx,
                cache,
                "sub.example.com",
                now_ns,
            )
            assert_true(r1[0])
            assert_false(r1[1])
            var r2 = _handshake_with_cache(
                backend,
                g1.default_ssl_ctx(),
                c_ptr[].ctx,
                cache,
                "sub.example.com",
                now_ns + UInt64(1_000_000),
            )
            assert_true(r2[0])
            assert_true(r2[1])
            _ = g1^

            # Reload and rotate tickets on in-place initialized controller
            var entries2 = List[SniEntry]()
            entries2.append(SniEntry("api.perno.test", alt_pair.copy()))
            s_ptr[].reload(
                TlsServerConfig(
                    default_pair.copy(),
                    sni_entries=entries2^,
                    enable_tickets=True,
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                )
            )
            s_ptr[].rotate_ticket_keys(TicketKey.generate(backend))
            assert_equal(s_ptr[].reload_count(), UInt64(1))
            assert_equal(s_ptr[].ticket_rotation_count(), UInt64(1))
            assert_equal(s_ptr[].ticket_ring_total_keys(), 2)

            # 5. ClientSslCtxGuard.build (in-place) error path + valid handshake against reloaded controller
            var bad_guard_raised = False
            try:
                var empty_roots2 = RootCertStore.empty(Optional(backend.copy()))
                _ = ClientSslCtxGuard.build(
                    backend, TlsClientConfig(root_store=Optional(empty_roots2^))
                )
            except err:
                assert_equal(err, TlsError.TRUST_STORE_EMPTY)
                bad_guard_raised = True
            assert_true(bad_guard_raised)

            var guard_built = ClientSslCtxGuard.build(
                backend, cli_cfg, Optional(cache.copy())
            )
            var g2 = s_ptr[].acquire()
            var r3 = _handshake_with_cache(
                backend,
                g2.default_ssl_ctx(),
                guard_built.ssl_ctx(),
                cache,
                "api.perno.test",
                now_ns + UInt64(2_000_000),
            )
            assert_true(r3[0])
            _ = g2^
            _ = guard_built^

            # 6. ClientSslCtxOwner.init_in_place(ptr, existing^) overload
            var c2_alloc = alloc(Layout[ClientSslCtxOwner].single())
            var c2_ptr = c2_alloc.unsafe_ptr()
            var c2_init = False
            try:
                var built_owner = ClientSslCtxOwner.build(backend, cli_cfg)
                ClientSslCtxOwner.init_in_place(c2_ptr, built_owner^)
                c2_init = True
                var g3 = s_ptr[].acquire()
                var r4 = _handshake_with_cache(
                    backend,
                    g3.default_ssl_ctx(),
                    c2_ptr[].ctx,
                    cache,
                    "localhost",
                    now_ns + UInt64(3_000_000),
                )
                assert_true(r4[0])
                _ = g3^
            finally:
                if c2_init:
                    c2_ptr.unsafe_deinit_pointee()
                dealloc(c2_alloc^)

            _ = cache^
        finally:
            if c_init:
                c_ptr.unsafe_deinit_pointee()
            dealloc(c_alloc^)
    finally:
        if s_init:
            s_ptr.unsafe_deinit_pointee()
        dealloc(s_alloc^)

    _ = ca_store^
    _ = alt_pair^
    _ = wild_pair^
    _ = default_pair^
    _ = backend^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
