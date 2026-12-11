"""M2 tests for bounded LRU+TTL `SessionCache`, deterministic `now_ns` expiry, `new_session_cb`, and TSan safety."""

from std.collections import Array
from std.ffi import c_int
from std.memory import MutOpaquePointer, Pointer
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_true,
)

from perno import Duration
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.certs import CertKeyPair, RootCertStore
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
    configure_peer_verification,
)
from perno_tls.ffi.openssl3 import (
    SSL_ERROR_WANT_READ,
    SSL_ERROR_WANT_WRITE,
    BytePtr,
    Opaque,
    OpenSslLib,
)
from perno_tls.session_cache import (
    SessionCache,
    format_alpn_csv,
    make_session_cache_key,
)
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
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


def _mint_real_ssl_session(
    backend: OpenSsl3Backend,
    server_ctx: Opaque,
    client_ctx: Opaque,
    cache_opt: Optional[SessionCache],
    cache_key: String,
    now_ns: UInt64,
) raises -> Tuple[Optional[Opaque], Bool]:
    """Performs a TLS 1.3 handshake + application-data exchange (so NewSessionTicket
    arrives and triggers `new_session_cb`) and returns `(Option[SSL_SESSION*], reused)`.
    """
    ref lib = backend.lib()
    var s_pair = backend.create_bio_pair(32_768)
    var c_pair = backend.create_bio_pair(32_768)

    guard case .some(s_ssl) = lib.ssl_new(server_ctx) else:
        raise Error("ssl_new(server) failed")
    guard case .some(c_ssl) = lib.ssl_new(client_ctx) else:
        lib.ssl_free(s_ssl)
        raise Error("ssl_new(client) failed")

    var client_ex = ClientSslExData(cache_key, now_ns)
    _ = lib.ssl_set_ex_data(
        c_ssl,
        lib.ssl_ex_index(),
        Optional(
            Pointer(to=client_ex)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        ),
    )

    if case .some(ref sc) = cache_opt:
        if case .some(cached_sess) = sc.get(cache_key, now_ns):
            _ = lib.ssl_set_session(c_ssl, cached_sess)
            lib.ssl_session_free(cached_sess)

    lib.ssl_set_bio(s_ssl, s_pair[0], s_pair[0])
    lib.ssl_set_bio(c_ssl, c_pair[0], c_pair[0])
    lib.ssl_set_accept_state(s_ssl)
    lib.ssl_set_connect_state(c_ssl)

    configure_peer_verification(lib, c_ssl, "localhost", TlsVerifyMode.FULL)
    var t_secs = VALID_NOT_BEFORE_SECS + 10_000
    if case .some(sp) = lib.ssl_get0_param(s_ssl):
        lib.x509_verify_param_set_time(sp, t_secs)
    if case .some(cp) = lib.ssl_get0_param(c_ssl):
        lib.x509_verify_param_set_time(cp, t_secs)

    var c_done = False
    var s_done = False
    for _ in range(64):
        if not c_done:
            var crc = lib.ssl_do_handshake(c_ssl)
            if crc == 1:
                c_done = True
            else:
                _ = lib.drain_errors()
        _ = _pump_bio_pair(lib, c_pair[1], s_pair[1])
        if not s_done:
            var src = lib.ssl_do_handshake(s_ssl)
            if src == 1:
                s_done = True
            else:
                _ = lib.drain_errors()
        _ = _pump_bio_pair(lib, s_pair[1], c_pair[1])
        if c_done and s_done:
            break

    # Trigger TLS 1.3 NewSessionTicket send from server -> client SSL_read
    var msg = String("ping")
    var wrc = lib.ssl_write(
        s_ssl,
        msg.as_bytes()
        .unsafe_ptr()
        .as_imm()
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[ImmUntrackedOrigin](),
        c_int(4),
    )
    _ = msg^
    if wrc <= 0:
        _ = lib.drain_errors()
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
    var sess_opt = lib.ssl_get1_session(c_ssl)

    _ = lib.ssl_shutdown(c_ssl)
    _ = lib.ssl_shutdown(s_ssl)
    _ = lib.ssl_set_ex_data(c_ssl, lib.ssl_ex_index(), None)
    _ = client_ex
    lib.ssl_free(c_ssl)
    lib.ssl_free(s_ssl)
    backend.free_bio(c_pair[1])
    backend.free_bio(s_pair[1])
    return (sess_opt, reused)


def test_cache_keys_and_disabled() raises:
    assert_equal(
        format_alpn_csv(["h2", "http/1.1"]),
        "h2,http/1.1",
    )
    var k1 = make_session_cache_key("example.com", UInt16(443), "h2")
    var k2 = make_session_cache_key("example.com", UInt16(8443), "h2")
    assert_true(k1 != k2)

    var backend = OpenSsl3Backend()
    var disabled = SessionCache(
        backend,
        SessionCacheConfig(max_entries=0, ttl=Duration.secs(60)),
    )
    assert_equal(disabled.capacity(), 0)
    assert_equal(disabled.len(), 0)
    assert_true(disabled.get(k1, UInt64(1_000)) is None)


def test_lru_eviction_ttl_and_new_session_cb() raises:
    var backend = OpenSsl3Backend()
    var pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ca_store = RootCertStore.empty(Optional(backend.copy()))
    _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var srv_cfg = TlsServerConfig(
        pair^,
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    var ctrl = ServerSnapshotController(backend.copy(), srv_cfg^)
    var snap = ctrl.acquire()

    var cache = SessionCache(
        backend,
        SessionCacheConfig(
            max_entries=2,
            ttl=Duration.secs(10),
            mode=SessionCacheMode.SHARED,
        ),
    )
    var cli_cfg = TlsClientConfig(
        verify_mode=TlsVerifyMode.FULL,
        root_store=Optional(ca_store^),
        session_cache=SessionCacheConfig(
            max_entries=2,
            ttl=Duration.secs(10),
            mode=SessionCacheMode.SHARED,
        ),
        tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
    )
    var cli_ctx = ClientSslCtxOwner.build(
        backend, cli_cfg, Optional(cache.copy())
    )

    var t0 = UInt64(1_000_000_000_000)
    var key_a = make_session_cache_key("a.localhost", UInt16(443), "h2")
    var key_b = make_session_cache_key("b.localhost", UInt16(443), "h2")
    var key_c = make_session_cache_key("c.localhost", UInt16(443), "h2")

    # Handshake A triggers new_session_cb -> stores in cache automatically (ref transferred)
    var r_a = _mint_real_ssl_session(
        backend,
        snap.default_ssl_ctx(),
        cli_ctx.ctx,
        Optional(cache.copy()),
        key_a,
        t0,
    )
    assert_false(r_a[1])
    if case .some(s) = r_a[0]:
        backend.lib().ssl_session_free(s)
    assert_equal(cache.len(), 1)

    # Second handshake to A at t0 + 5s reuses cached session!
    var r_a_resumed = _mint_real_ssl_session(
        backend,
        snap.default_ssl_ctx(),
        cli_ctx.ctx,
        Optional(cache.copy()),
        key_a,
        t0 + UInt64(5_000_000_000),
    )
    assert_true(r_a_resumed[1])
    if case .some(s) = r_a_resumed[0]:
        backend.lib().ssl_session_free(s)

    # Insert B -> cache has [B, A] (capacity 2)
    var r_b = _mint_real_ssl_session(
        backend,
        snap.default_ssl_ctx(),
        cli_ctx.ctx,
        Optional(cache.copy()),
        key_b,
        t0 + UInt64(1_000_000_000),
    )
    if case .some(s) = r_b[0]:
        backend.lib().ssl_session_free(s)
    assert_equal(cache.len(), 2)

    # Promote A to MRU at t0 + 6s so B becomes LRU
    var hit_a = cache.get(key_a, t0 + UInt64(6_000_000_000))
    assert_true(Bool(hit_a))
    if case .some(s) = hit_a:
        backend.lib().ssl_session_free(s)

    # Insert C -> evicts B (LRU), keeps A and C
    var r_c = _mint_real_ssl_session(
        backend,
        snap.default_ssl_ctx(),
        cli_ctx.ctx,
        Optional(cache.copy()),
        key_c,
        t0 + UInt64(7_000_000_000),
    )
    if case .some(s) = r_c[0]:
        backend.lib().ssl_session_free(s)
    assert_equal(cache.len(), 2)
    assert_true(cache.get(key_b, t0 + UInt64(7_000_000_000)) is None)

    var hit_a2 = cache.get(key_a, t0 + UInt64(8_000_000_000))
    assert_true(Bool(hit_a2))
    if case .some(s) = hit_a2:
        backend.lib().ssl_session_free(s)

    # Deterministic TTL expiry: A was inserted at t0 + 5s (or t0), check past t0 + 16s
    var expired_a = cache.get(key_a, t0 + UInt64(20_000_000_000))
    assert_true(expired_a is None)
    assert_equal(cache.len(), 1)

    # clear() frees remaining entries cleanly
    cache.clear()
    assert_equal(cache.len(), 0)

    # clone_isolated() creates independent SHARD_LOCAL cache
    var iso = cache.clone_isolated()
    assert_equal(iso.mode(), SessionCacheMode.SHARD_LOCAL)
    assert_equal(iso.capacity(), 2)
    _ = snap^
    _ = ctrl^
    _ = cli_ctx^


struct _WorkerArgs(Movable):
    var backend: OpenSsl3Backend
    var cache: SessionCache
    var seed_sess: Opaque
    var tid: Int

    def __init__(
        out self,
        backend: OpenSsl3Backend,
        cache: SessionCache,
        seed_sess: Opaque,
        tid: Int,
    ):
        self.backend = backend.copy()
        self.cache = cache.copy()
        self.seed_sess = seed_sess
        self.tid = tid


def _cache_stress_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var w = arg.unsafe_bitcast[_WorkerArgs]()
    ref lib = w[].backend.lib()
    var t0 = UInt64(10_000_000_000)
    for i in range(60):
        var key = make_session_cache_key(
            "host-" + String(i % 12), UInt16(443), "h2"
        )
        if i % 3 == 0:
            if lib.ssl_session_up_ref(w[].seed_sess) == 1:
                if not w[].cache.put(key, w[].seed_sess, t0 + UInt64(i)):
                    lib.ssl_session_free(w[].seed_sess)
        else:
            if case .some(s) = w[].cache.get(key, t0 + UInt64(i)):
                lib.ssl_session_free(s)
    return arg


def test_multithread_shared_cache_stress() raises:
    var backend = OpenSsl3Backend()
    var pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ca_store = RootCertStore.empty(Optional(backend.copy()))
    _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var ctrl = ServerSnapshotController(backend.copy(), TlsServerConfig(pair^))
    var snap = ctrl.acquire()
    var cli_ctx = ClientSslCtxOwner.build(
        backend,
        TlsClientConfig(
            verify_mode=TlsVerifyMode.FULL,
            root_store=Optional(ca_store^),
        ),
    )
    var minted = _mint_real_ssl_session(
        backend,
        snap.default_ssl_ctx(),
        cli_ctx.ctx,
        None,
        "seed",
        UInt64(1_000),
    )
    _ = snap^
    _ = ctrl^
    _ = cli_ctx^
    guard case .some(seed_sess) = minted[0] else:
        raise Error("Expected minted SSL_SESSION")

    var shared_cache = SessionCache(
        backend,
        SessionCacheConfig(
            max_entries=8,
            ttl=Duration.secs(60),
            mode=SessionCacheMode.SHARED,
        ),
    )

    var args = List[_WorkerArgs](capacity=4)
    for t in range(4):
        args.append(_WorkerArgs(backend, shared_cache, seed_sess, t))

    var threads = List[Thread](capacity=4)
    for t in range(4):
        threads.append(
            Thread.spawn(
                _cache_stress_worker,
                Pointer(to=args[t])
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUntrackedOrigin](),
            )
        )
    for t in range(4):
        assert_equal(threads[t].join(), Int32(0))
    _ = args^

    assert_true(shared_cache.len() <= 8)
    shared_cache.clear()
    assert_equal(shared_cache.len(), 0)
    backend.lib().ssl_session_free(seed_sess)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
