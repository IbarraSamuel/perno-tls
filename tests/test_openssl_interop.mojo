"""Live interoperability tests against OpenSSL 3.x CLI (`openssl s_client` & `openssl s_server`).

Asserts the active `openssl` binary is OpenSSL 3.x (inside `pixi run`) and exercises:
  1. `perno-tls` server <-> `openssl s_client`:
     - TLS 1.3 + ALPN `h2`
     - TLS 1.2 ECDHE-AEAD cipher negotiation
     - SNI exact (`api.perno.test`) & wildcard (`sub.example.com`)
     - mTLS (`ClientAuthMode.REQUIRED`) accept & reject-without-cert
     - OCSP stapling DER inspection (`-status`)
     - TLS 1.3 stateless session ticket resumption (`-sess_out` / `-sess_in`)
  2. `perno-tls` client <-> `openssl s_server`:
     - TLS 1.3 + ALPN + `ClosingTlsStream.close()` (`-rev` echo)
     - TLS 1.2 + ALPN
     - mTLS client certificate (`client_cert`)
"""

from std.atomic import Atomic
from std.collections import List
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.os import mkdir, remove, rmdir
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import sleep

from perno import (
    Duration,
    FiberIo,
    IoError,
    RuntimeConfig,
    SockAddr,
    StopToken,
    TcpListener,
    TcpStream,
)
from perno.bytes import Bytes
from perno.spi import Proactor, Runtime, read_exact, with_default_runtime
from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    OcspResponse,
    RootCertStore,
    SniEntry,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsError,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsStream,
    TlsVersion,
)
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    CLIENT_CERT_PEM,
    CLIENT_KEY_PEM,
    INTERMEDIATE_CERT_PEM,
    SERVER_KEY_PEM,
    SERVER_LEAF_CERT_PEM,
    WILDCARD_KEY_PEM,
    sample_ocsp_der,
    server_chain_pem,
    wildcard_chain_pem,
)
from tests.support.test_runtime import (
    LiveRuntimeApp,
    TestThread as Thread,
    run_live_runtime,
)


comptime _INTEROP_DIR: StaticString = "/tmp/perno_tls_openssl_interop"


def _write_text_file(path: String, text: String) raises:
    with open(path, "w") as f:
        f.write(text)


def _write_bytes_file(path: String, data: List[UInt8]) raises:
    with open(path, "w") as f:
        _ = f.write_bytes(Span(data))


def _remove_if_exists(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _setup_fixtures() raises:
    if not exists(String(_INTEROP_DIR)):
        mkdir(String(_INTEROP_DIR))
    _write_text_file(String(_INTEROP_DIR, "/ca.pem"), String(CA_CERT_PEM))
    _write_text_file(
        String(_INTEROP_DIR, "/server_leaf.pem"), String(SERVER_LEAF_CERT_PEM)
    )
    _write_text_file(
        String(_INTEROP_DIR, "/intermediate.pem"), String(INTERMEDIATE_CERT_PEM)
    )
    _write_text_file(
        String(_INTEROP_DIR, "/server_chain.pem"), server_chain_pem()
    )
    _write_text_file(
        String(_INTEROP_DIR, "/server_key.pem"), String(SERVER_KEY_PEM)
    )
    _write_text_file(
        String(_INTEROP_DIR, "/wildcard_chain.pem"), wildcard_chain_pem()
    )
    _write_text_file(
        String(_INTEROP_DIR, "/wildcard_key.pem"), String(WILDCARD_KEY_PEM)
    )
    _write_text_file(
        String(_INTEROP_DIR, "/alt_cert.pem"), String(ALT_CERT_PEM)
    )
    _write_text_file(String(_INTEROP_DIR, "/alt_key.pem"), String(ALT_KEY_PEM))
    _write_text_file(
        String(_INTEROP_DIR, "/client_cert.pem"), String(CLIENT_CERT_PEM)
    )
    _write_text_file(
        String(_INTEROP_DIR, "/client_key.pem"), String(CLIENT_KEY_PEM)
    )
    _write_bytes_file(String(_INTEROP_DIR, "/ocsp.der"), sample_ocsp_der())


def _cleanup_fixtures():
    var files: List[StaticString] = [
        "/ca.pem",
        "/server_leaf.pem",
        "/intermediate.pem",
        "/server_chain.pem",
        "/server_key.pem",
        "/wildcard_chain.pem",
        "/wildcard_key.pem",
        "/alt_cert.pem",
        "/alt_key.pem",
        "/client_cert.pem",
        "/client_key.pem",
        "/ocsp.der",
        "/sess_ticket.pem",
    ]
    for f in files:
        _remove_if_exists(String(_INTEROP_DIR, f))
    if exists(String(_INTEROP_DIR)):
        try:
            rmdir(String(_INTEROP_DIR))
        except:
            pass


def _assert_openssl_3() raises:
    var ver = run("openssl version")
    assert_true(
        "OpenSSL 3." in ver,
        String(t"expected OpenSSL 3.x inside pixi environment, got: {ver}"),
    )


# ===-----------------------------------------------------------------------===#
# Server Interop Thread (`perno-tls` Server <-> `openssl s_client`)
# ===-----------------------------------------------------------------------===#


struct _ServerRunnerArgs:
    var port: Atomic[Int32]
    var expected_conns: Int
    var mTLS: Bool
    var failed: Atomic[UInt8]
    var saw_resumed: Atomic[UInt8]
    var saw_mtls_subject: Atomic[UInt8]

    def __init__(out self, expected_conns: Int, mTLS: Bool):
        self.port = Atomic[Int32](Int32(0))
        self.expected_conns = expected_conns
        self.mTLS = mTLS
        self.failed = Atomic[UInt8](UInt8(0))
        self.saw_resumed = Atomic[UInt8](UInt8(0))
        self.saw_mtls_subject = Atomic[UInt8](UInt8(0))


struct _ServerWorkerApp(LiveRuntimeApp):
    comptime Result = Bool
    var ctx: MutPointer[_ServerRunnerArgs, MutUntrackedOrigin]

    def __init__(
        out self, ctx: MutPointer[_ServerRunnerArgs, MutUntrackedOrigin]
    ):
        self.ctx = ctx

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var ctx = self.ctx

        def _entry(mut io: FiberIo[P]) raises {var ctx} -> Bool:
            var def_pair = CertKeyPair.from_pem_bytes(
                server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
            )
            var wild_pair = CertKeyPair.from_pem_bytes(
                wildcard_chain_pem().as_bytes(), WILDCARD_KEY_PEM.as_bytes()
            )
            var alt_pair = CertKeyPair.from_pem_bytes(
                ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
            )
            var entries = List[SniEntry]()
            entries.append(SniEntry("*.example.com", wild_pair^))
            entries.append(SniEntry("api.perno.test", alt_pair^))

            var cfg: TlsServerConfig
            if ctx[].mTLS:
                var ca_store = RootCertStore.empty()
                _ = ca_store.add_pem_bytes(CA_CERT_PEM.as_bytes())
                cfg = TlsServerConfig(
                    def_pair^,
                    sni_entries=entries^,
                    client_auth=ClientAuthMode.REQUIRED,
                    client_ca_store=Optional(ca_store^),
                    ocsp_response=Optional(OcspResponse(sample_ocsp_der())),
                    tls_config=TlsConfig(
                        alpn_protocols=[String("h2"), String("http/1.1")]
                    ),
                )
            else:
                cfg = TlsServerConfig(
                    def_pair^,
                    sni_entries=entries^,
                    ocsp_response=Optional(OcspResponse(sample_ocsp_der())),
                    tls_config=TlsConfig(
                        alpn_protocols=[String("h2"), String("http/1.1")]
                    ),
                )

            var acceptor = TlsAcceptor(cfg^)
            var listener = TlsListener.bind(io, SockAddr.loopback(0), acceptor)
            var bound_port = Int32(listener.local_addr().port())
            ctx[].port.store[ordering=.release](bound_port)

            with listener^.closing(io) as l:
                for _ in range(ctx[].expected_conns):
                    try:
                        var st = l[].accept(
                            io,
                            stop_token=StopToken(),
                        )
                        with st^.closing(io) as s:
                            var info = s.connection_info()
                            if info.resumed:
                                ctx[].saw_resumed.store[ordering=.release](
                                    UInt8(1)
                                )
                            if info.peer_verified:
                                if case .some(ref subj) = info.peer_subject:
                                    if "perno-client" in subj:
                                        ctx[].saw_mtls_subject.store[
                                            ordering=.release
                                        ](UInt8(1))
                            s.write_all(
                                io,
                                Bytes.from_static("PERNO_SRV_OK\n").as_span(),
                            )
                            var rbuf = Array[UInt8, 128](fill=UInt8(0))
                            var n = s.read(io, Span(rbuf))
                            if n > 0:
                                s.write_all(io, Span(rbuf)[0:n])
                    except:
                        # e.g. rejected mTLS unauthenticated client
                        pass
            return True

        return rt.run_fiber(_entry)


def _server_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var ctx = arg.unsafe_bitcast[_ServerRunnerArgs]()
    try:
        var app = _ServerWorkerApp(ctx)
        _ = run_live_runtime(app, RuntimeConfig(num_p_shards=1))
    except:
        ctx[].failed.store[ordering=.release](UInt8(1))
    return arg


def _wait_for_port(
    port_atom: MutPointer[Atomic[Int32], MutUntrackedOrigin]
) -> Int32:
    for _ in range(200):
        var p = port_atom[].load[ordering=.acquire]()
        if p > 0:
            return p
        sleep(0.01)
    return Int32(0)


def _run_s_client(port: Int32, extra_args: String) raises -> String:
    var marker = "__SCLIENT_EXIT__:"
    var ca_path = String(_INTEROP_DIR, "/ca.pem")
    var cmd = String(
        t"(printf 'ping-from-s-client\\n'; sleep 0.15) | openssl s_client"
        t" -connect 127.0.0.1:{port} -CAfile {ca_path} -verify_return_error"
        t" {extra_args} 2>&1; echo \"{marker}$?\""
    )
    return run(cmd)


def test_openssl_s_client_against_perno_tls_server() raises:
    _assert_openssl_3()
    _setup_fixtures()
    try:
        # 1. Main server covering TLS 1.3 + ALPN, TLS 1.2 ECDHE-AEAD, SNI, OCSP, resumption (6 conns)
        var args = _ServerRunnerArgs(6, False)
        var thr = Thread.spawn(
            _server_worker,
            Pointer(to=args)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
        )
        var port = _wait_for_port(
            Pointer(to=args.port).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        assert_true(port > 0, "perno-tls server failed to bind")

        # 1a. TLS 1.3 + ALPN h2 + OCSP stapling
        var out1 = _run_s_client(
            port, "-tls1_3 -alpn h2 -servername localhost -status"
        )
        assert_true("__SCLIENT_EXIT__:0" in out1, out1)
        assert_true("TLSv1.3" in out1, out1)
        assert_true("ALPN protocol: h2" in out1, out1)
        assert_true("OCSP Response Status: successful" in out1, out1)
        assert_true("PERNO_SRV_OK" in out1, out1)
        assert_true("ping-from-s-client" in out1, out1)

        # 1b. TLS 1.2 ECDHE-AEAD + ALPN http/1.1
        var out2 = _run_s_client(
            port, "-tls1_2 -alpn http/1.1 -servername localhost"
        )
        assert_true("__SCLIENT_EXIT__:0" in out2, out2)
        assert_true("TLSv1.2" in out2, out2)
        assert_true("ECDHE-" in out2, out2)
        assert_true("ALPN protocol: http/1.1" in out2, out2)

        # 1c. Wildcard SNI (*.example.com)
        var out3 = _run_s_client(port, "-tls1_3 -servername sub.example.com")
        assert_true("__SCLIENT_EXIT__:0" in out3, out3)
        assert_true("*.example.com" in out3, out3)

        # 1d. Exact SNI (api.perno.test)
        var out4 = _run_s_client(port, "-tls1_3 -servername api.perno.test")
        assert_true("__SCLIENT_EXIT__:0" in out4, out4)
        assert_true("api.perno.test" in out4, out4)

        # 1e. Session ticket resumption (-sess_out then -sess_in)
        var sess_path = String(_INTEROP_DIR, "/sess_ticket.pem")
        var out5 = _run_s_client(
            port, String(t"-tls1_3 -servername localhost -sess_out {sess_path}")
        )
        assert_true("__SCLIENT_EXIT__:0" in out5, out5)
        assert_true(exists(sess_path))
        var out6 = _run_s_client(
            port, String(t"-tls1_3 -servername localhost -sess_in {sess_path}")
        )
        assert_true("__SCLIENT_EXIT__:0" in out6, out6)
        assert_true("Reused, TLSv1.3" in out6, out6)

        assert_equal(thr.join(), Int32(0))
        assert_equal(args.failed.load[ordering=.acquire](), UInt8(0))
        assert_equal(args.saw_resumed.load[ordering=.acquire](), UInt8(1))

        # 2. mTLS REQUIRED server: reject client without cert, accept client with cert
        var mtls_args = _ServerRunnerArgs(2, True)
        var mthr = Thread.spawn(
            _server_worker,
            Pointer(to=mtls_args)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
        )
        var mport = _wait_for_port(
            Pointer(to=mtls_args.port).unsafe_origin_cast[MutUntrackedOrigin]()
        )
        assert_true(mport > 0, "mTLS server failed to bind")

        # 2a. Without client cert -> TLS handshake fails / no PERNO_SRV_OK
        var mout_fail = _run_s_client(mport, "-tls1_3 -servername localhost")
        assert_false("PERNO_SRV_OK" in mout_fail, mout_fail)

        # 2b. With valid client cert -> succeeds and server sees CN=perno-client
        var c_cert = String(_INTEROP_DIR, "/client_cert.pem")
        var c_key = String(_INTEROP_DIR, "/client_key.pem")
        var mout_ok = _run_s_client(
            mport,
            String(
                t"-tls1_3 -servername localhost -cert {c_cert} -key {c_key}"
            ),
        )
        assert_true("__SCLIENT_EXIT__:0" in mout_ok, mout_ok)
        assert_true("PERNO_SRV_OK" in mout_ok, mout_ok)

        assert_equal(mthr.join(), Int32(0))
        assert_equal(mtls_args.failed.load[ordering=.acquire](), UInt8(0))
        assert_equal(
            mtls_args.saw_mtls_subject.load[ordering=.acquire](), UInt8(1)
        )
    finally:
        _cleanup_fixtures()


# ===-----------------------------------------------------------------------===#
# Client Interop (`perno-tls` Client <-> `openssl s_server`)
# ===-----------------------------------------------------------------------===#


struct _SServerCmdArgs:
    var cmd: String
    var output: String
    var failed: UInt8

    def __init__(out self, var cmd: String):
        self.cmd = cmd^
        self.output = String("")
        self.failed = UInt8(0)


def _s_server_worker(
    arg: MutOpaquePointer[MutUntrackedOrigin],
) -> MutOpaquePointer[MutUntrackedOrigin]:
    var st = arg.unsafe_bitcast[_SServerCmdArgs]()
    try:
        st[].output = run(st[].cmd)
    except:
        st[].failed = UInt8(1)
    return arg


def _reserve_loopback_port_fn[P: Proactor](mut rt: Runtime[P]) raises -> UInt16:
    def _entry(mut io: FiberIo[P]) raises -> UInt16:
        var l = TcpListener.bind(io, SockAddr.loopback(0))
        var p = l.local_addr().port()
        l^.close(io)
        return p

    return rt.run_fiber(_entry)


def _reserve_loopback_port() raises -> UInt16:
    return with_default_runtime[UInt16, _reserve_loopback_port_fn](
        RuntimeConfig(num_p_shards=1)
    )


def _connect_with_retry[
    P: Proactor
](
    mut io: FiberIo[P],
    connector: TlsConnector,
    addr: SockAddr,
    server_name: StringSpan,
) raises -> TlsStream[TcpStream]:
    for attempt in range(40):
        try:
            return connector.connect_addr(io, addr, server_name)
        except err:
            if (
                err != TlsError.from_io_error(IoError.CONNREFUSED)
                or attempt == 39
            ):
                raise err
            io.sleep(Duration.ms(25))
    raise TlsError.HANDSHAKE_FAILED


struct _Cli1App(LiveRuntimeApp):
    comptime Result = Bool
    var port1: UInt16

    def __init__(out self, port1: UInt16):
        self.port1 = port1

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var port1 = self.port1

        def _cli1(mut io: FiberIo[P]) raises {var port1} -> Bool:
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())

            # 1a. TLS 1.3 + ALPN h2 + ClosingTlsStream.close()
            var cfg13 = TlsClientConfig(
                root_store=Optional(roots.copy()),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2")],
                    alpn_required=True,
                ),
            )
            var conn13 = TlsConnector(cfg13^)
            var addr = SockAddr.loopback(port1)
            var st13 = _connect_with_retry(io, conn13, addr, "localhost")
            with st13^.closing(io) as s:
                var info = s.connection_info()
                assert_equal(info.version, TlsVersion.TLS_1_3)
                assert_true(info.alpn == Optional(String("h2")))
                assert_true(info.peer_verified)
                s.write_all(io, Bytes.from_static("hello13\n").as_span())
                var rbuf = Array[UInt8, 16](fill=UInt8(0))
                read_exact(s[], io, Span(rbuf)[0:8])
                assert_equal(
                    String(unsafe_from_utf8=Span(rbuf)[0:8]), "31olleh\n"
                )

            # 1b. TLS 1.2 + ALPN http/1.1
            var cfg12 = TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    min_version=Optional(TlsVersion.TLS_1_2),
                    max_version=Optional(TlsVersion.TLS_1_2),
                    alpn_protocols=[String("http/1.1")],
                ),
            )
            var conn12 = TlsConnector(cfg12^)
            var st12 = _connect_with_retry(io, conn12, addr, "localhost")
            with st12^.closing(io) as s:
                var info = s.connection_info()
                assert_equal(info.version, TlsVersion.TLS_1_2)
                assert_true(info.alpn == Optional(String("http/1.1")))
                s.write_all(io, Bytes.from_static("abcd\n").as_span())
                var rbuf = Array[UInt8, 16](fill=UInt8(0))
                read_exact(s[], io, Span(rbuf)[0:5])
                assert_equal(String(unsafe_from_utf8=Span(rbuf)[0:5]), "dcba\n")
            return True

        return rt.run_fiber(_cli1)


struct _CliMtlsApp(LiveRuntimeApp):
    comptime Result = Bool
    var port2: UInt16

    def __init__(out self, port2: UInt16):
        self.port2 = port2

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var port2 = self.port2

        def _cli_mtls(mut io: FiberIo[P]) raises {var port2} -> Bool:
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
            var c_pair = CertKeyPair.from_pem_bytes(
                CLIENT_CERT_PEM.as_bytes(), CLIENT_KEY_PEM.as_bytes()
            )
            var cfg = TlsClientConfig(
                root_store=Optional(roots^),
                client_cert=Optional(c_pair^),
            )
            var conn = TlsConnector(cfg^)
            var st = _connect_with_retry(
                io, conn, SockAddr.loopback(port2), "localhost"
            )
            with st^.closing(io) as s:
                assert_true(s.connection_info().peer_verified)
                s.write_all(io, Bytes.from_static("mtls!\n").as_span())
                var rbuf = Array[UInt8, 16](fill=UInt8(0))
                read_exact(s[], io, Span(rbuf)[0:6])
                assert_equal(
                    String(unsafe_from_utf8=Span(rbuf)[0:6]), "!sltm\n"
                )
            return True

        return rt.run_fiber(_cli_mtls)


def test_perno_tls_client_against_openssl_s_server() raises:
    _assert_openssl_3()
    _setup_fixtures()
    try:
        var srv_leaf = String(_INTEROP_DIR, "/server_leaf.pem")
        var srv_chain = String(_INTEROP_DIR, "/intermediate.pem")
        var srv_key = String(_INTEROP_DIR, "/server_key.pem")
        var ca_path = String(_INTEROP_DIR, "/ca.pem")
        var ocsp_path = String(_INTEROP_DIR, "/ocsp.der")

        # 1. s_server accepting 2 connections (TLS 1.3 + TLS 1.2) with ALPN + OCSP + -rev echo
        var port1 = _reserve_loopback_port()
        var cmd1 = String(
            t"openssl s_server -accept 127.0.0.1:{port1} -cert"
            t" {srv_leaf} -cert_chain {srv_chain} -key {srv_key} -CAfile"
            t" {ca_path} -alpn h2,http/1.1 -status_file {ocsp_path} -rev"
            t" -naccept 2 -quiet 2>&1"
        )
        var s_arg1 = _SServerCmdArgs(cmd1^)
        var s_thr1 = Thread.spawn(
            _s_server_worker,
            Pointer(to=s_arg1)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
        )

        var ok1: Bool
        try:
            var app1 = _Cli1App(port1)
            ok1 = run_live_runtime(app1, RuntimeConfig(num_p_shards=1))
        except err:
            assert_equal(s_thr1.join(), Int32(0))
            raise Error(
                String(
                    t"cli1 failed ({err}); s_server failed={s_arg1.failed}"
                    t" output:\n{s_arg1.output}"
                )
            )
        assert_true(ok1)
        assert_equal(s_thr1.join(), Int32(0))
        assert_equal(s_arg1.failed, UInt8(0))

        # 2. s_server requiring mTLS (-Verify 1) with -rev echo
        var port2 = _reserve_loopback_port()
        var cmd2 = String(
            t"openssl s_server -accept 127.0.0.1:{port2} -cert {srv_leaf}"
            t" -cert_chain {srv_chain} -key {srv_key} -CAfile {ca_path}"
            t" -Verify 1 -verify_return_error -rev -naccept 1 -quiet 2>&1"
        )
        var s_arg2 = _SServerCmdArgs(cmd2^)
        var s_thr2 = Thread.spawn(
            _s_server_worker,
            Pointer(to=s_arg2)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin](),
        )

        var ok2: Bool
        try:
            var app2 = _CliMtlsApp(port2)
            ok2 = run_live_runtime(app2, RuntimeConfig(num_p_shards=1))
        except err:
            assert_equal(s_thr2.join(), Int32(0))
            raise Error(
                String(
                    t"cli_mtls failed ({err}); s_server failed={s_arg2.failed}"
                    t" output:\n{s_arg2.output}"
                )
            )
        assert_true(ok2)
        assert_equal(s_thr2.join(), Int32(0))
        assert_equal(s_arg2.failed, UInt8(0))
    finally:
        _cleanup_fixtures()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
