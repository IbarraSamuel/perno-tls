from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    OcspResponse,
    RootCertStore,
    TlsClientConfig,
    TlsConfig,
    TlsError,
    TlsErrorCode,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
)
from perno_tls._compat import rebind_var
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.experimental import (
    OpenSslVersionInfo,
    TlsRuntimeStats,
    TlsStatsCollector,
    probe_openssl_version_info,
)
from perno_tls.spi import (
    BioPair,
    ClientSslCtxGuard,
    ClientSslCtxOwner,
    ServerSnapshotController,
    TlsClockHook,
    TlsConnectionInfo,
    TlsIoStep,
    TlsSession,
)
from tests.support.test_certs import (
    ALT_CERT_PEM,
    CA_CERT_PEM,
    CLIENT_CERT_PEM,
    CLIENT_KEY_PEM,
    EXPIRED_CERT_PEM,
    EXPIRED_KEY_PEM,
    EXPIRED_NOT_AFTER_SECS,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    ca_cert_der,
    sample_ocsp_der,
    server_chain_pem,
)


def _pump_one_way(mut src: TlsSession, mut dst: TlsSession) -> Int:
    var moved = 0
    while src.net_pending() > 0:
        var rview = src.net_read_view()
        if len(rview) == 0:
            break
        var wview = dst.net_write_view()
        if len(wview) == 0:
            break
        var n = len(rview) if len(rview) <= len(wview) else len(wview)
        for i in range(n):
            wview[i] = rview[i]
        src.net_read_commit(n)
        dst.net_write_commit(n)
        moved += n
    return moved


def _pump_bidirectional(mut a: TlsSession, mut b: TlsSession):
    for _ in range(64):
        var m1 = _pump_one_way(a, b)
        var m2 = _pump_one_way(b, a)
        if m1 == 0 and m2 == 0:
            break


def _handshake_pair(
    mut client: TlsSession, mut server: TlsSession
) raises TlsError:
    for _ in range(64):
        var cs = client.handshake_step()
        _pump_bidirectional(client, server)
        var ss = server.handshake_step()
        _pump_bidirectional(client, server)
        if cs.is_error():
            raise cs.error()
        if ss.is_error():
            raise ss.error()
        if cs.is_done() and ss.is_done():
            return
    raise TlsError.HANDSHAKE_FAILED


def _make_server_ctrl(
    cert_pem: StringSpan,
    key_pem: StaticString,
    *,
    preset: TlsProtocolPreset = TlsProtocolPreset.DEFAULT,
    client_auth: ClientAuthMode = ClientAuthMode.NONE,
    use_ca: Bool = False,
) raises -> ServerSnapshotController:
    var srv_cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
    )
    srv_cfg.tls_config.preset = preset
    srv_cfg.tls_config.alpn_protocols.append(String("h2"))
    srv_cfg.tls_config.alpn_protocols.append(String("http/1.1"))
    srv_cfg.client_auth = client_auth
    if use_ca:
        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        srv_cfg.client_ca_store = Optional(store^)
    var be = OpenSsl3Backend()
    return ServerSnapshotController(be^, srv_cfg^)


def _make_client_guard(
    *,
    preset: TlsProtocolPreset = TlsProtocolPreset.DEFAULT,
    with_ca: Bool = True,
    use_wrong_ca: Bool = False,
    with_client_cert: Bool = False,
    alpn: StaticString = "h2",
    alpn_required: Bool = False,
) raises -> ClientSslCtxGuard:
    var cli_cfg = TlsClientConfig()
    cli_cfg.tls_config.preset = preset
    if alpn.byte_length() > 0:
        cli_cfg.tls_config.alpn_protocols.append(String(alpn))
    cli_cfg.tls_config.alpn_required = alpn_required
    if use_wrong_ca:
        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(ALT_CERT_PEM.as_bytes())
        cli_cfg.root_store = Optional(store^)
    elif with_ca:
        var store = RootCertStore.empty()
        _ = store.add_pem_bytes(CA_CERT_PEM.as_bytes())
        cli_cfg.root_store = Optional(store^)
    else:
        cli_cfg.root_store = Optional(RootCertStore.empty())
    if with_client_cert:
        cli_cfg.client_cert = Optional(
            CertKeyPair.from_pem_bytes(
                CLIENT_CERT_PEM.as_bytes(), CLIENT_KEY_PEM.as_bytes()
            )
        )
    var be = OpenSsl3Backend()
    var owner = ClientSslCtxOwner.build(be, cli_cfg)
    return ClientSslCtxGuard(owner^)


def test_bio_pair_and_validation() raises:
    var be = OpenSsl3Backend()
    var raised = False
    try:
        var _bp = BioPair(be, buf_size=0)
    except err:
        raised = rebind_var[TlsError](err) == TlsError.INVALID_CONFIG
    assert_true(raised)

    var s_chain = server_chain_pem()
    var srv_ctrl = _make_server_ctrl(s_chain, SERVER_KEY_PEM)
    var sg = srv_ctrl.acquire()
    var sess_raised = False
    try:
        var _s = TlsSession.new_server(
            be, sg^, bio_buf_size=TlsConfig.MIN_BIO_BUF_SIZE - 1
        )
    except err:
        sess_raised = rebind_var[TlsError](err) == TlsError.INVALID_CONFIG
    assert_true(sess_raised)

    var bp = BioPair(be, buf_size=TlsConfig.MIN_BIO_BUF_SIZE)
    assert_equal(bp.net_pending(), 0)
    assert_true(bp.net_write_guarantee() >= TlsConfig.MIN_BIO_BUF_SIZE)
    bp.free_now()


def test_sans_io_handshake_and_connection_info() raises:
    var be = OpenSsl3Backend()
    var s_chain = server_chain_pem()
    var srv_ctrl = _make_server_ctrl(s_chain, SERVER_KEY_PEM)
    var cli_guard = _make_client_guard(alpn="h2", alpn_required=True)

    var t_now = VALID_NOT_BEFORE_SECS + 10_000
    var srv_guard = srv_ctrl.acquire()
    var server = TlsSession.new_server(
        be, srv_guard^, verify_time_secs=Optional(t_now)
    )
    var client = TlsSession.new_client(
        be,
        cli_guard.copy(),
        "localhost",
        alpn_required=True,
        verify_time_secs=Optional(t_now),
    )

    _handshake_pair(client, server)
    assert_true(client.handshake_done)
    assert_true(server.handshake_done)

    var info = client.connection_info()
    assert_true(info.alpn == Optional(String("h2")))
    assert_true(info.sni == Optional(String("localhost")))
    assert_true(info.cipher_name.byte_length() > 0)
    assert_true(info.peer_verified)
    assert_true(info.peer_cert_der is not None)
    assert_true(info.peer_subject is not None)
    assert_true(info.peer_issuer is not None)

    client.free_now()
    server.free_now()


def test_sans_io_large_payload_ring_wraparound() raises:
    var be = OpenSsl3Backend()
    var s_chain = server_chain_pem()
    var srv_ctrl = _make_server_ctrl(s_chain, SERVER_KEY_PEM)
    var cli_guard = _make_client_guard(alpn="")

    var t_now = VALID_NOT_BEFORE_SECS + 10_000
    var srv_guard = srv_ctrl.acquire()
    var server = TlsSession.new_server(
        be,
        srv_guard^,
        bio_buf_size=TlsConfig.MIN_BIO_BUF_SIZE,
        verify_time_secs=Optional(t_now),
    )
    var client = TlsSession.new_client(
        be,
        cli_guard.copy(),
        "localhost",
        bio_buf_size=TlsConfig.MIN_BIO_BUF_SIZE,
        verify_time_secs=Optional(t_now),
    )
    _handshake_pair(client, server)

    var total = 96 * 1024
    var payload = List[UInt8](capacity=total)
    for i in range(total):
        payload.append(UInt8((i * 31 + 7) & 0xFF))

    var received = List[UInt8](capacity=total)
    var sent = 0
    var scratch = Array[UInt8, 8192](fill=UInt8(0))

    while len(received) < total:
        if sent < total:
            var chunk_end = sent + 4096
            if chunk_end > total:
                chunk_end = total
            var ws = client.write_plaintext(payload[sent:chunk_end])
            if ws.is_bytes():
                sent += ws.bytes
        _pump_bidirectional(client, server)
        while True:
            var rs = server.read_plaintext(Span(scratch))
            if rs.is_bytes() and rs.bytes > 0:
                for i in range(rs.bytes):
                    received.append(scratch[i])
            else:
                break
        _pump_bidirectional(client, server)

    assert_equal(len(received), total)
    for i in range(total):
        if received[i] != payload[i]:
            raise Error("payload mismatch at byte")


def test_sans_io_tls13_key_update() raises:
    var be = OpenSsl3Backend()
    var s_chain = server_chain_pem()
    var srv_ctrl = _make_server_ctrl(
        s_chain, SERVER_KEY_PEM, preset=TlsProtocolPreset.TLS_1_3_ONLY
    )
    var cli_guard = _make_client_guard(
        preset=TlsProtocolPreset.TLS_1_3_ONLY, alpn=""
    )

    var t_now = VALID_NOT_BEFORE_SECS + 10_000
    var srv_guard = srv_ctrl.acquire()
    var server = TlsSession.new_server(
        be, srv_guard^, verify_time_secs=Optional(t_now)
    )
    var client = TlsSession.new_client(
        be, cli_guard.copy(), "localhost", verify_time_secs=Optional(t_now)
    )
    _handshake_pair(client, server)

    client.key_update(request_peer_update=True)
    _pump_bidirectional(client, server)

    var msg = String("after-key-update")
    var ws = client.write_plaintext(msg.as_bytes())
    assert_equal(ws.bytes, msg.byte_length())
    _pump_bidirectional(client, server)

    var buf = Array[UInt8, 64](fill=UInt8(0))
    var rs = server.read_plaintext(Span(buf))
    assert_equal(rs.bytes, msg.byte_length())
    _pump_bidirectional(client, server)

    var ack = String("server-ack")
    var sws = server.write_plaintext(ack.as_bytes())
    assert_equal(sws.bytes, ack.byte_length())
    _pump_bidirectional(client, server)

    var crs = client.read_plaintext(Span(buf))
    assert_equal(crs.bytes, ack.byte_length())


def test_sans_io_shutdown_and_unexpected_eof() raises:
    var be = OpenSsl3Backend()
    var s_chain = server_chain_pem()
    var srv_ctrl = _make_server_ctrl(s_chain, SERVER_KEY_PEM)
    var cli_guard = _make_client_guard(alpn="")
    var t_now = VALID_NOT_BEFORE_SECS + 10_000

    # 1) Graceful close_notify
    var srv_g1 = srv_ctrl.acquire()
    var s1 = TlsSession.new_server(
        be, srv_g1^, verify_time_secs=Optional(t_now)
    )
    var c1 = TlsSession.new_client(
        be, cli_guard.copy(), "localhost", verify_time_secs=Optional(t_now)
    )
    _handshake_pair(c1, s1)
    _ = c1.shutdown_step()
    _pump_bidirectional(c1, s1)
    var buf = Array[UInt8, 32](fill=UInt8(0))
    var eof_step = s1.read_plaintext(Span(buf))
    assert_true(eof_step.is_eof())

    # 2) Unclean EOF with ignore_unexpected_eof=False -> UNEXPECTED_EOF
    var srv_g2 = srv_ctrl.acquire()
    var s2 = TlsSession.new_server(
        be,
        srv_g2^,
        ignore_unexpected_eof=False,
        verify_time_secs=Optional(t_now),
    )
    var c2 = TlsSession.new_client(
        be, cli_guard.copy(), "localhost", verify_time_secs=Optional(t_now)
    )
    _handshake_pair(c2, s2)
    _ = s2.signal_transport_eof()
    var bad_eof = s2.read_plaintext(Span(buf))
    assert_true(bad_eof.is_error())
    assert_true(bad_eof.error() == TlsError.UNEXPECTED_EOF)
    assert_true(s2.last_read_error().code == TlsErrorCode.UNEXPECTED_EOF)

    # 3) Unclean EOF with ignore_unexpected_eof=True -> clean EOF
    var srv_g3 = srv_ctrl.acquire()
    var s3 = TlsSession.new_server(
        be,
        srv_g3^,
        ignore_unexpected_eof=True,
        verify_time_secs=Optional(t_now),
    )
    var c3 = TlsSession.new_client(
        be, cli_guard.copy(), "localhost", verify_time_secs=Optional(t_now)
    )
    _handshake_pair(c3, s3)
    _ = s3.signal_transport_eof()
    var ok_eof = s3.read_plaintext(Span(buf))
    assert_true(ok_eof.is_eof())


def test_sans_io_verification_errors() raises:
    var be = OpenSsl3Backend()
    var t_now = VALID_NOT_BEFORE_SECS + 10_000

    # 1) Expired cert via verify_time_secs
    var exp_ctrl = _make_server_ctrl(EXPIRED_CERT_PEM, EXPIRED_KEY_PEM)
    var cli_guard = _make_client_guard(alpn="")
    var sg1 = exp_ctrl.acquire()
    var s1 = TlsSession.new_server(
        be, sg1^, verify_time_secs=Optional(EXPIRED_NOT_AFTER_SECS + 10_000)
    )
    var c1 = TlsSession.new_client(
        be,
        cli_guard.copy(),
        "expired.example.com",
        verify_time_secs=Optional(EXPIRED_NOT_AFTER_SECS + 10_000),
    )
    var got_expired = False
    try:
        _handshake_pair(c1, s1)
    except err:
        got_expired = rebind_var[TlsError](err) == TlsError.EXPIRED_CERT
    assert_true(got_expired)

    # 2) Hostname mismatch
    var s_chain = server_chain_pem()
    var ok_ctrl = _make_server_ctrl(s_chain, SERVER_KEY_PEM)
    var sg2 = ok_ctrl.acquire()
    var s2 = TlsSession.new_server(be, sg2^, verify_time_secs=Optional(t_now))
    var c2 = TlsSession.new_client(
        be,
        cli_guard.copy(),
        "wrong.example.com",
        verify_time_secs=Optional(t_now),
    )
    var got_host = False
    try:
        _handshake_pair(c2, s2)
    except err:
        got_host = rebind_var[TlsError](err) == TlsError.HOSTNAME_MISMATCH
    assert_true(got_host)

    # 3) Unknown CA
    var wrong_ca_guard = _make_client_guard(use_wrong_ca=True, alpn="")
    var sg3 = ok_ctrl.acquire()
    var s3 = TlsSession.new_server(be, sg3^, verify_time_secs=Optional(t_now))
    var c3 = TlsSession.new_client(
        be, wrong_ca_guard^, "localhost", verify_time_secs=Optional(t_now)
    )
    var got_ca = False
    try:
        _handshake_pair(c3, s3)
    except err:
        got_ca = rebind_var[TlsError](err) == TlsError.UNKNOWN_CA
    assert_true(got_ca)

    # 4) mTLS required, no client cert
    var mtls_cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(
            s_chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
    )
    mtls_cfg.client_auth = ClientAuthMode.REQUIRED
    var ca_store = RootCertStore.empty()
    ca_store.add_der_bytes(ca_cert_der())
    mtls_cfg.client_ca_store = Optional(ca_store^)
    var mtls_ctrl = ServerSnapshotController(be.copy(), mtls_cfg^)
    var sg4 = mtls_ctrl.acquire()
    var s4 = TlsSession.new_server(be, sg4^, verify_time_secs=Optional(t_now))
    var c4 = TlsSession.new_client(
        be, cli_guard.copy(), "localhost", verify_time_secs=Optional(t_now)
    )
    var got_mtls_fail = False
    try:
        _handshake_pair(c4, s4)
    except err:
        var te = rebind_var[TlsError](err)
        got_mtls_fail = (
            te == TlsError.NO_PEER_CERT
            or te == TlsError.CERT_VERIFY_FAILED
            or te == TlsError.HANDSHAKE_FAILED
        )
    assert_true(got_mtls_fail)


def test_experimental_and_clock_hook() raises:
    var info: OpenSslVersionInfo = probe_openssl_version_info()
    assert_true(info.major >= 3)
    assert_true(info.crypto_path.byte_length() > 0)
    assert_true(info.ssl_path.byte_length() > 0)

    var stats = TlsRuntimeStats()
    stats.record_handshake(resumed=True)
    stats.record_handshake_failure()
    assert_equal(stats.handshakes_completed, UInt64(1))
    assert_equal(stats.handshakes_resumed, UInt64(1))
    assert_equal(stats.handshakes_failed, UInt64(1))
    assert_true(String(stats).byte_length() > 0)
    stats.reset()
    assert_equal(stats.handshakes_completed, UInt64(0))

    var fixed = TlsClockHook.fixed(1_700_000_000)
    assert_equal(fixed.now_unix_secs(), Int64(1_700_000_000))
    var wall = TlsClockHook.wall_clock()
    assert_true(wall.now_unix_secs() > 1_577_836_800)


def test_zero_alloc_accessors_peer_ocsp_and_wired_stats() raises:
    """P2-1a + P2-16a: zero-alloc session accessors, client peer OCSP stapling, and wired `TlsStatsCollector`.
    """
    var be = OpenSsl3Backend()
    var t_now = VALID_NOT_BEFORE_SECS + 10_000
    var expected_ocsp = sample_ocsp_der()

    var srv_tls = TlsConfig(
        preset=TlsProtocolPreset.TLS_1_3_ONLY,
        alpn_protocols=["h2"],
    )
    var srv_pair = CertKeyPair.from_pem_bytes(
        server_chain_pem().as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        Optional(be.copy()),
    )
    var srv_cfg = TlsServerConfig(
        srv_pair^,
        ocsp_response=Optional(
            OcspResponse.from_der_bytes(Span(expected_ocsp))
        ),
        tls_config=srv_tls^,
    )
    var ctrl = ServerSnapshotController(be.copy(), srv_cfg^)

    var ca_store = RootCertStore.empty(Optional(be.copy()))
    ca_store.add_der_bytes(ca_cert_der())
    var cli_cfg = TlsClientConfig(
        verify_mode=TlsVerifyMode.FULL,
        root_store=Optional(ca_store.copy()),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=["h2"],
        ),
        request_ocsp_staple=True,
    )
    var cli_guard = ClientSslCtxGuard(ClientSslCtxOwner.build(be, cli_cfg))

    var srv_stats = TlsStatsCollector()
    var cli_stats = TlsStatsCollector()

    var sg = ctrl.acquire()
    var srv = TlsSession.new_server(
        be,
        sg^,
        verify_time_secs=Optional(t_now),
        stats=Optional(srv_stats.copy()),
    )
    var cli = TlsSession.new_client(
        be,
        cli_guard.copy(),
        "localhost",
        verify_time_secs=Optional(t_now),
        stats=Optional(cli_stats.copy()),
    )
    _handshake_pair(cli, srv)

    # Zero-alloc accessors on both sides
    assert_true(Bool(cli.cipher_name()))
    assert_true(Bool(srv.cipher_name()))
    assert_true(cli.peer_verified())
    assert_false(srv.peer_verified())
    assert_true(Bool(cli.protocol_version_name()))
    if case .some(vname) = cli.protocol_version_name():
        assert_equal(vname, "TLSv1.3")
    if case .some(svname) = srv.protocol_version_name():
        assert_equal(svname, "TLSv1.3")

    # Client received stapled OCSP response bytes matching server staple
    guard case .some(ocsp_span) = cli.peer_ocsp_response_bytes() else:
        raise Error("expected client peer_ocsp_response_bytes()")
    assert_equal(len(ocsp_span), len(expected_ocsp))
    for i in range(len(expected_ocsp)):
        assert_equal(ocsp_span[i], expected_ocsp[i])

    guard case .some(ocsp_owned) = cli.peer_ocsp_response() else:
        raise Error("expected client peer_ocsp_response()")
    assert_equal(ocsp_owned.len(), len(expected_ocsp))

    var info = cli.connection_info()
    assert_true(Bool(info.peer_ocsp_response))
    if case .some(ref info_ocsp) = info.peer_ocsp_response:
        assert_equal(info_ocsp.len(), len(expected_ocsp))
    if case .some(cname) = cli.cipher_name():
        assert_equal(String(cname), info.cipher_name)

    # Exchange encrypted data and verify stats counters
    var msg = String("hello wired stats")
    var wstep = cli.write_plaintext(msg.as_bytes())
    assert_true(wstep.is_bytes())
    _ = _pump_one_way(cli, srv)
    var rx = List[UInt8](length=64, fill=UInt8(0))
    var rstep = srv.read_plaintext(Span(rx))
    assert_true(rstep.is_bytes())
    assert_equal(rstep.bytes_count(), msg.byte_length())

    var cs = cli_stats.snapshot()
    var ss = srv_stats.snapshot()
    assert_equal(cs.handshakes_completed, UInt64(1))
    assert_equal(cs.active_sessions, UInt64(1))
    assert_equal(cs.bytes_encrypted, UInt64(msg.byte_length()))
    assert_equal(ss.handshakes_completed, UInt64(1))
    assert_equal(ss.active_sessions, UInt64(1))
    assert_equal(ss.bytes_decrypted, UInt64(msg.byte_length()))

    cli.free_now()
    srv.free_now()
    assert_equal(cli_stats.snapshot().active_sessions, UInt64(0))
    assert_equal(srv_stats.snapshot().active_sessions, UInt64(0))

    # Client with request_ocsp_staple=False must NOT receive an OCSP staple
    var no_ocsp_cfg = TlsClientConfig(
        verify_mode=TlsVerifyMode.FULL,
        root_store=Optional(ca_store^),
        tls_config=TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            alpn_protocols=["h2"],
        ),
        request_ocsp_staple=False,
    )
    var no_ocsp_guard = ClientSslCtxGuard(
        ClientSslCtxOwner.build(be, no_ocsp_cfg)
    )
    var sg2 = ctrl.acquire()
    var srv2 = TlsSession.new_server(be, sg2^, verify_time_secs=Optional(t_now))
    var cli2 = TlsSession.new_client(
        be, no_ocsp_guard^, "localhost", verify_time_secs=Optional(t_now)
    )
    _handshake_pair(cli2, srv2)
    assert_false(Bool(cli2.peer_ocsp_response_bytes()))
    assert_false(Bool(cli2.peer_ocsp_response()))
    cli2.free_now()
    srv2.free_now()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
