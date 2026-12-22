"""M2 tests for `TlsConfig`, `CertKeyPair`, `RootCertStore`, trust store isolation, and peer verification."""

from std.collections import Array
from std.ffi import c_int, c_size_t
from std.memory import Pointer
from std.os import getenv, mkdir, remove, rmdir, setenv, unsetenv
from std.reflection import reflect
from std.testing import (
    TestSuite,
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.certs import (
    CertKeyPair,
    OcspResponse,
    RootCertStore,
    SniEntry,
)
from perno_tls.config import (
    ClientAuthMode,
    TlsClientConfig,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
    TlsVersion,
    encode_alpn_wire,
)
from perno_tls.context import (
    ClientSslCtxOwner,
    ServerSnapshotController,
    configure_peer_verification,
    normalize_hostname_or_ip,
)
from perno_tls.error import (
    TlsError,
    TlsLastError,
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_HOSTNAME_MISMATCH,
    X509_V_ERR_IP_ADDRESS_MISMATCH,
    X509_V_OK,
)
from perno_tls.ffi.openssl3 import (
    SSL_ERROR_WANT_READ,
    SSL_ERROR_WANT_WRITE,
    TLSEXT_NAMETYPE_host_name,
    BytePtr,
    ImmBytePtr,
    Opaque,
    OpenSslLib,
    TLS1_3_VERSION,
)
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    CLIENT_CERT_PEM,
    CLIENT_KEY_PEM,
    EXPIRED_CERT_PEM,
    EXPIRED_KEY_PEM,
    EXPIRED_NOT_AFTER_SECS,
    EXPIRED_NOT_BEFORE_SECS,
    SERVER_KEY_PEM,
    SERVER_LEAF_CERT_PEM,
    VALID_NOT_BEFORE_SECS,
    ca_cert_der,
    sample_ocsp_der,
    server_chain_pem,
    server_der_chain,
    server_key_der,
)


def _pump_bio_pair(
    ref lib: OpenSslLib,
    src_bio: Opaque,
    dst_bio: Opaque,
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


def _run_memory_handshake(
    backend: OpenSsl3Backend,
    server_ctx: Opaque,
    client_ctx: Opaque,
    server_name: StringSpan,
    verify_mode: TlsVerifyMode,
    unix_time_secs: Int64,
) raises -> Tuple[Int32, Int, String, Bool, Optional[String]]:
    """Drives a full client<->server TLS handshake over BIO pairs and returns
    `(verify_result, negotiated_version, alpn_selected, handshake_ok, server_sni)`.
    """
    ref lib = backend.lib()
    var s_pair = backend.create_bio_pair(32_768)
    var c_pair = backend.create_bio_pair(32_768)

    guard case .some(s_ssl) = lib.ssl_new(server_ctx) else:
        backend.free_bio(s_pair[0])
        backend.free_bio(s_pair[1])
        backend.free_bio(c_pair[0])
        backend.free_bio(c_pair[1])
        raise Error("SSL_new(server) failed")
    guard case .some(c_ssl) = lib.ssl_new(client_ctx) else:
        lib.ssl_free(s_ssl)
        backend.free_bio(s_pair[1])
        backend.free_bio(c_pair[0])
        backend.free_bio(c_pair[1])
        raise Error("SSL_new(client) failed")

    lib.ssl_set_bio(s_ssl, s_pair[0], s_pair[0])
    lib.ssl_set_bio(c_ssl, c_pair[0], c_pair[0])
    lib.ssl_set_accept_state(s_ssl)
    lib.ssl_set_connect_state(c_ssl)

    configure_peer_verification(lib, c_ssl, server_name, verify_mode)

    if case .some(sparam) = lib.ssl_get0_param(s_ssl):
        lib.x509_verify_param_set_time(sparam, unix_time_secs)
    if case .some(cparam) = lib.ssl_get0_param(c_ssl):
        lib.x509_verify_param_set_time(cparam, unix_time_secs)

    var c_done = False
    var s_done = False
    var ok = False
    var iters = 0
    while iters < 64:
        iters += 1
        if not c_done:
            var crc = lib.ssl_do_handshake(c_ssl)
            if crc == 1:
                c_done = True
            else:
                var cerr = lib.ssl_get_error(c_ssl, crc)
                _ = lib.drain_errors()
                if cerr != SSL_ERROR_WANT_READ and cerr != SSL_ERROR_WANT_WRITE:
                    break

        _ = _pump_bio_pair(lib, c_pair[1], s_pair[1])

        if not s_done:
            var src = lib.ssl_do_handshake(s_ssl)
            if src == 1:
                s_done = True
            else:
                var serr = lib.ssl_get_error(s_ssl, src)
                _ = lib.drain_errors()
                if serr != SSL_ERROR_WANT_READ and serr != SSL_ERROR_WANT_WRITE:
                    break

        _ = _pump_bio_pair(lib, s_pair[1], c_pair[1])

        if c_done and s_done:
            ok = True
            break

    var verify_res = Int32(lib.ssl_get_verify_result(c_ssl))
    var ver = Int(lib.ssl_version(c_ssl))

    var alpn_str = String()
    var alpn_opt: Optional[ImmBytePtr] = None
    var alpn_len = c_int(0)
    lib.ssl_get0_alpn_selected(
        c_ssl,
        Pointer(to=alpn_opt)
        .unsafe_bitcast[ImmBytePtr]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
        Pointer(to=alpn_len)
        .unsafe_bitcast[UInt32]()
        .unsafe_origin_cast[MutUntrackedOrigin](),
    )
    if Int(alpn_len) > 0:
        if case .some(aptr) = alpn_opt:
            var sp = Span[UInt8, ImmUntrackedOrigin](
                unsafe_ptr=aptr, length=Int(alpn_len)
            )
            alpn_str = String(StringSpan(unsafe_from_utf8=sp))

    var server_sni: Optional[String] = None
    if case .some(sni_cs) = lib.ssl_get_servername(
        s_ssl, TLSEXT_NAMETYPE_host_name
    ):
        server_sni = Optional(
            String(StringSpan(unsafe_from_utf8=sni_cs.as_bytes()))
        )

    _ = lib.drain_errors()
    lib.ssl_free(c_ssl)
    lib.ssl_free(s_ssl)
    backend.free_bio(c_pair[1])
    backend.free_bio(s_pair[1])
    return (verify_res, ver, alpn_str^, ok, server_sni^)


def test_config_validation() raises:
    var cfg = TlsConfig()
    assert_equal(cfg.bio_buf_size, 32_768)
    assert_false(cfg.release_buffers)
    assert_false(cfg.ignore_unexpected_eof)
    assert_false(cfg.wait_for_peer_close_notify)
    cfg.validate()

    var min_bio = TlsConfig(bio_buf_size=18_432)
    min_bio.validate()

    var too_small_bio = TlsConfig(bio_buf_size=18_431)
    with assert_raises():
        too_small_bio.validate()

    var tls13 = TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY)
    var vers = tls13.resolved_versions()
    assert_equal(vers[0], TlsVersion.TLS_1_3)
    assert_equal(vers[1], TlsVersion.TLS_1_3)

    var conflicting = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        min_version=TlsVersion.TLS_1_2,
    )
    with assert_raises():
        conflicting.validate()

    var inverted = TlsConfig(
        min_version=TlsVersion.TLS_1_3,
        max_version=TlsVersion.TLS_1_2,
    )
    with assert_raises():
        inverted.validate()

    var alpn: List[String] = ["h2", "http/1.1"]
    var wire = encode_alpn_wire(alpn)
    assert_equal(len(wire), 12)
    assert_equal(wire[0], UInt8(2))
    assert_equal(wire[3], UInt8(8))

    var empty_alpn: List[String] = [""]
    with assert_raises():
        _ = encode_alpn_wire(empty_alpn)


def test_pem_and_der_full_chain_loading() raises:
    var backend = OpenSsl3Backend()
    var chain_pem = server_chain_pem()
    var pair = CertKeyPair.from_pem_bytes(
        chain_pem.as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    assert_equal(pair.chain_len(), 2)

    # Copy retains refcounted handles cleanly
    var pair_copy = pair.copy()
    assert_equal(pair_copy.chain_len(), 2)

    # DER full-chain + DER private key
    var der_chain = server_der_chain()
    var key_der = server_key_der()
    var der_pair = CertKeyPair.from_der_bytes(
        der_chain, Span(key_der), Optional(backend.copy())
    )
    assert_equal(der_pair.chain_len(), 2)

    # PEM files loader (uses temp files only for testing file loader, then cleans up)
    var cert_path = String("/tmp/perno_tls_m2_test_cert.pem")
    var key_path = String("/tmp/perno_tls_m2_test_key.pem")
    var cf = open(cert_path, "w")
    cf.write(chain_pem)
    cf^.close()
    var kf = open(key_path, "w")
    kf.write(SERVER_KEY_PEM)
    kf^.close()

    var file_pair = CertKeyPair.from_pem_files(
        cert_path, key_path, Optional(backend.copy())
    )
    assert_equal(file_pair.chain_len(), 2)
    remove(cert_path)
    remove(key_path)


def test_key_mismatch_and_invalid_pem() raises:
    var backend = OpenSsl3Backend()

    # Mismatched private key must raise TlsError.KEY_MISMATCH
    var got_mismatch = False
    try:
        _ = CertKeyPair.from_pem_bytes(
            SERVER_LEAF_CERT_PEM.as_bytes(),
            ALT_KEY_PEM.as_bytes(),
            Optional(backend.copy()),
        )
    except err:
        assert_equal(err, TlsError.KEY_MISMATCH)
        got_mismatch = True
    assert_true(got_mismatch)

    # Empty or invalid PEM must raise TlsError.INVALID_PEM
    var got_invalid = False
    try:
        _ = CertKeyPair.from_pem_bytes(
            String("not a pem").as_bytes(),
            SERVER_KEY_PEM.as_bytes(),
            Optional(backend.copy()),
        )
    except err:
        assert_equal(err, TlsError.INVALID_PEM)
        got_invalid = True
    assert_true(got_invalid)


def test_zero_raw_key_retention() raises:
    # Structural reflection check: CertKeyPair has NO List[UInt8] or String fields
    comptime fields = reflect[CertKeyPair].field_types()
    comptime for i in range(fields.length):
        comptime assert fields[i] != String
        comptime assert fields[i] != List[UInt8]

    var slot = TlsLastError()
    slot.set(TlsError.KEY_MISMATCH, ossl_err=UInt64(0x1400007B))
    var ctx = slot.context(op="load_cert")
    var formatted = String(ctx)
    assert_false("BEGIN EC PRIVATE KEY" in formatted)
    assert_false("BEGIN PRIVATE KEY" in formatted)


def test_hermetic_root_store_and_system_trust_store() raises:
    var backend = OpenSsl3Backend()

    # Empty explicit RootCertStore must raise TlsError.TRUST_STORE_EMPTY
    var empty_store = RootCertStore.empty(Optional(backend.copy()))
    assert_equal(empty_store.len(), 0)
    var got_empty_err = False
    try:
        var cfg = TlsClientConfig(root_store=Optional(empty_store^))
        _ = ClientSslCtxOwner.build(backend, cfg)
    except err:
        assert_equal(err, TlsError.TRUST_STORE_EMPTY)
        got_empty_err = True
    assert_true(got_empty_err)

    # Hermetic RootCertStore loaded via PEM + DER
    var store = RootCertStore.empty(Optional(backend.copy()))
    var added = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
    assert_equal(added, 1)
    assert_equal(store.len(), 1)

    var der_store = RootCertStore.empty(Optional(backend.copy()))
    var ca_der = ca_cert_der()
    der_store.add_der_bytes(Span(ca_der))
    assert_equal(der_store.len(), 1)

    var hermetic_cfg = TlsClientConfig(root_store=Optional(store^))
    var hermetic_ctx = ClientSslCtxOwner.build(backend, hermetic_cfg)
    ref lib = backend.lib()
    guard case .some(xstore) = lib.ssl_ctx_get_cert_store(
        hermetic_ctx.ctx
    ) else:
        raise Error("Expected X509_STORE")
    guard case .some(objs) = lib.x509_store_get0_objects(xstore) else:
        raise Error("Expected X509_STORE objects")
    # Hermetic store must have EXACTLY 1 cert (no system roots leaked in!)
    assert_equal(Int(lib.openssl_sk_num(objs)), 1)
    _ = hermetic_ctx^

    # System trust store (root_store=None) must load >= 1 root anchor
    var sys_cfg = TlsClientConfig()
    var sys_ctx = ClientSslCtxOwner.build(backend, sys_cfg)
    guard case .some(sxstore) = lib.ssl_ctx_get_cert_store(sys_ctx.ctx) else:
        raise Error("Expected system X509_STORE")
    guard case .some(sobjs) = lib.x509_store_get0_objects(sxstore) else:
        raise Error("Expected system X509_STORE objects")
    assert_true(Int(lib.openssl_sk_num(sobjs)) >= 1)
    _ = sys_ctx^


def test_ip_and_hostname_verification_alpn_ocsp_mtls_and_dst_clock() raises:
    var n1 = normalize_hostname_or_ip("[::1]")
    assert_equal(n1[0], "::1")
    assert_true(n1[1])
    var n2 = normalize_hostname_or_ip("127.0.0.1")
    assert_equal(n2[0], "127.0.0.1")
    assert_true(n2[1])
    var n3 = normalize_hostname_or_ip("localhost")
    assert_equal(n3[0], "localhost")
    assert_false(n3[1])

    var backend = OpenSsl3Backend()
    var server_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ca_store = RootCertStore.empty(Optional(backend.copy()))
    _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())

    var client_pair = CertKeyPair.from_pem_bytes(
        CLIENT_CERT_PEM.as_bytes(),
        CLIENT_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var ocsp = OcspResponse.from_der_bytes(Span(sample_ocsp_der()))

    var srv_tls_cfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=["h2", "http/1.1"],
    )
    var srv_cfg = TlsServerConfig(
        server_pair^,
        client_auth=ClientAuthMode.REQUIRED,
        client_ca_store=Optional(ca_store.copy()),
        ocsp_response=Optional(ocsp^),
        tls_config=srv_tls_cfg^,
    )
    var ctrl = ServerSnapshotController(backend.copy(), srv_cfg^)
    var guard_snap = ctrl.acquire()

    var cli_tls_cfg = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=["http/1.1", "h2"],
    )
    var cli_cfg = TlsClientConfig(
        verify_mode=TlsVerifyMode.FULL,
        root_store=Optional(ca_store.copy()),
        client_cert=Optional(client_pair^),
        tls_config=cli_tls_cfg^,
    )
    var cli_ctx = ClientSslCtxOwner.build(backend, cli_cfg)

    var now_valid = VALID_NOT_BEFORE_SECS + 10_000

    # DNS hostname match + full chain + mTLS + TLS 1.3 + ALPN server preference ("h2")
    var r_dns = _run_memory_handshake(
        backend,
        guard_snap.default_ssl_ctx(),
        cli_ctx.ctx,
        "localhost",
        TlsVerifyMode.FULL,
        now_valid,
    )
    assert_true(r_dns[3])
    assert_equal(r_dns[0], X509_V_OK)
    assert_equal(r_dns[1], Int(TLS1_3_VERSION))
    assert_equal(r_dns[2], "h2")
    assert_true(Bool(r_dns[4]))
    assert_equal(r_dns[4].value(), "localhost")

    # IPv4 literal SAN match (no SNI sent)
    var r_v4 = _run_memory_handshake(
        backend,
        guard_snap.default_ssl_ctx(),
        cli_ctx.ctx,
        "127.0.0.1",
        TlsVerifyMode.FULL,
        now_valid,
    )
    assert_true(r_v4[3])
    assert_equal(r_v4[0], X509_V_OK)
    assert_false(Bool(r_v4[4]))

    # Bracketed IPv6 literal SAN match (stripped [::1] -> ::1, no SNI sent)
    var r_v6 = _run_memory_handshake(
        backend,
        guard_snap.default_ssl_ctx(),
        cli_ctx.ctx,
        "[::1]",
        TlsVerifyMode.FULL,
        now_valid,
    )
    assert_true(r_v6[3])
    assert_equal(r_v6[0], X509_V_OK)
    assert_false(Bool(r_v6[4]))

    # Hostname mismatch must fail verification
    var r_bad_host = _run_memory_handshake(
        backend,
        guard_snap.default_ssl_ctx(),
        cli_ctx.ctx,
        "wrong.example.com",
        TlsVerifyMode.FULL,
        now_valid,
    )
    assert_false(r_bad_host[3])
    assert_equal(r_bad_host[0], X509_V_ERR_HOSTNAME_MISMATCH)
    assert_true(Bool(r_bad_host[4]))
    assert_equal(r_bad_host[4].value(), "wrong.example.com")

    # IP mismatch must fail verification
    var r_bad_ip = _run_memory_handshake(
        backend,
        guard_snap.default_ssl_ctx(),
        cli_ctx.ctx,
        "127.0.0.2",
        TlsVerifyMode.FULL,
        now_valid,
    )
    assert_false(r_bad_ip[3])
    assert_equal(r_bad_ip[0], X509_V_ERR_IP_ADDRESS_MISMATCH)
    assert_false(Bool(r_bad_ip[4]))
    _ = guard_snap^
    _ = ctrl^
    _ = cli_ctx^

    # DST Clock Hook test against expired cert (2020-01-01 .. 2021-01-01)
    var exp_pair = CertKeyPair.from_pem_bytes(
        EXPIRED_CERT_PEM.as_bytes(),
        EXPIRED_KEY_PEM.as_bytes(),
        Optional(backend.copy()),
    )
    var exp_srv_cfg = TlsServerConfig(exp_pair^)
    var exp_ctrl = ServerSnapshotController(backend.copy(), exp_srv_cfg^)
    var exp_guard = exp_ctrl.acquire()

    var cli_plain = ClientSslCtxOwner.build(
        backend,
        TlsClientConfig(
            verify_mode=TlsVerifyMode.FULL,
            root_store=Optional(ca_store.copy()),
        ),
    )

    var r_before_exp = _run_memory_handshake(
        backend,
        exp_guard.default_ssl_ctx(),
        cli_plain.ctx,
        "expired.example.com",
        TlsVerifyMode.FULL,
        EXPIRED_NOT_BEFORE_SECS + 1_000,
    )
    assert_true(r_before_exp[3])
    assert_equal(r_before_exp[0], X509_V_OK)

    var r_after_exp = _run_memory_handshake(
        backend,
        exp_guard.default_ssl_ctx(),
        cli_plain.ctx,
        "expired.example.com",
        TlsVerifyMode.FULL,
        EXPIRED_NOT_AFTER_SECS + 1_000,
    )
    assert_false(r_after_exp[3])
    assert_equal(r_after_exp[0], X509_V_ERR_CERT_HAS_EXPIRED)
    _ = exp_guard^
    _ = exp_ctrl^
    _ = cli_plain^


def test_shared_default_backend_and_ssl_cert_dir_trust_store() raises:
    # 1. Default backend=None calls share the process-wide OpenSsl3Backend.shared() singleton
    var chain_pem = server_chain_pem()
    var p1 = CertKeyPair.from_pem_bytes(
        chain_pem.as_bytes(), SERVER_KEY_PEM.as_bytes()
    )
    var p2 = CertKeyPair.from_pem_bytes(
        ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
    )
    var r1 = RootCertStore.empty()
    var b_shared = OpenSsl3Backend.shared()
    var addr_p1 = Int(Pointer(to=p1.backend().lib()))
    var addr_p2 = Int(Pointer(to=p2.backend().lib()))
    var addr_r1 = Int(Pointer(to=r1.backend().lib()))
    var addr_sh = Int(Pointer(to=b_shared.lib()))
    assert_equal(addr_p1, addr_sh)
    assert_equal(addr_p2, addr_sh)
    assert_equal(addr_r1, addr_sh)

    # Explicit isolated OpenSsl3Backend() still creates a distinct OpenSslLib instance
    var b_iso = OpenSsl3Backend()
    assert_true(Int(Pointer(to=b_iso.lib())) != addr_sh)
    _ = b_iso^

    # 2. SSL_CERT_DIR lazy hash-directory verification without system CA bundle fallback
    var cert_dir = String("/tmp/perno_tls_test_ssl_cert_dir")
    var hash_file = cert_dir + "/b55e2b87.0"
    try:
        remove(hash_file)
    except:
        pass
    try:
        rmdir(cert_dir)
    except:
        pass
    mkdir(cert_dir)
    var f = open(hash_file, "w")
    f.write(CA_CERT_PEM)
    f^.close()

    var prev_cert_file = getenv("SSL_CERT_FILE", "")
    var prev_cert_dir = getenv("SSL_CERT_DIR", "")
    _ = unsetenv("SSL_CERT_FILE")
    _ = setenv("SSL_CERT_DIR", cert_dir, True)
    try:
        var srv_ctrl = ServerSnapshotController(
            b_shared.copy(), TlsServerConfig(p1.copy())
        )
        var srv_guard = srv_ctrl.acquire()
        # root_store=None should load SSL_CERT_DIR lazily and verify our private test CA!
        var cli_ctx = ClientSslCtxOwner.build(
            b_shared, TlsClientConfig(verify_mode=TlsVerifyMode.FULL)
        )
        var r = _run_memory_handshake(
            b_shared,
            srv_guard.default_ssl_ctx(),
            cli_ctx.ctx,
            "localhost",
            TlsVerifyMode.FULL,
            VALID_NOT_BEFORE_SECS + 10_000,
        )
        assert_true(r[3], "SSL_CERT_DIR hash-indexed CA must verify test leaf")
        assert_equal(r[0], X509_V_OK)
        _ = cli_ctx^
        _ = srv_guard^
        _ = srv_ctrl^
    finally:
        if prev_cert_file != "":
            _ = setenv("SSL_CERT_FILE", prev_cert_file, True)
        else:
            _ = unsetenv("SSL_CERT_FILE")
        if prev_cert_dir != "":
            _ = setenv("SSL_CERT_DIR", prev_cert_dir, True)
        else:
            _ = unsetenv("SSL_CERT_DIR")
        try:
            remove(hash_file)
        except:
            pass
        try:
            rmdir(cert_dir)
        except:
            pass


def test_ssl_cert_dir_non_hashed_fallback() raises:
    """P2-10: `SSL_CERT_DIR` with non-hashed files must NOT skip system CA fallback.
    """
    var b_shared = OpenSsl3Backend.shared()
    var cert_dir = String("/tmp/perno_tls_test_ssl_cert_dir_unhashed")
    var readme_file = cert_dir + "/README.txt"
    var unhashed_pem = cert_dir + "/plain_ca.pem"
    try:
        remove(readme_file)
    except:
        pass
    try:
        remove(unhashed_pem)
    except:
        pass
    try:
        rmdir(cert_dir)
    except:
        pass
    mkdir(cert_dir)
    var f1 = open(readme_file, "w")
    f1.write("not a hashed cert dir\n")
    f1^.close()
    var f2 = open(unhashed_pem, "w")
    f2.write(CA_CERT_PEM)
    f2^.close()

    var prev_cert_file = getenv("SSL_CERT_FILE", "")
    var prev_cert_dir = getenv("SSL_CERT_DIR", "")
    _ = unsetenv("SSL_CERT_FILE")
    _ = setenv("SSL_CERT_DIR", cert_dir, True)
    try:
        var cli_ctx = ClientSslCtxOwner.build(
            b_shared, TlsClientConfig(verify_mode=TlsVerifyMode.FULL)
        )
        ref lib = b_shared.lib()
        guard case .some(xstore) = lib.ssl_ctx_get_cert_store(cli_ctx.ctx) else:
            raise Error("Expected X509_STORE")
        guard case .some(objs) = lib.x509_store_get0_objects(xstore) else:
            raise Error("Expected X509_STORE objects")
        # Because cert_dir has no `<8-hex>.<digits>` files, trust store loader
        # must fall back to system/conda CA roots (>= 1 loaded anchor).
        assert_true(
            Int(lib.openssl_sk_num(objs)) >= 1,
            "non-hashed SSL_CERT_DIR must fall back to system CA roots",
        )
        _ = cli_ctx^
    finally:
        if prev_cert_file != "":
            _ = setenv("SSL_CERT_FILE", prev_cert_file, True)
        else:
            _ = unsetenv("SSL_CERT_FILE")
        if prev_cert_dir != "":
            _ = setenv("SSL_CERT_DIR", prev_cert_dir, True)
        else:
            _ = unsetenv("SSL_CERT_DIR")
        try:
            remove(readme_file)
        except:
            pass
        try:
            remove(unhashed_pem)
        except:
            pass
        try:
            rmdir(cert_dir)
        except:
            pass


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
