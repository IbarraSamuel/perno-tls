"""Downstream `.mojoc` & `pixi-build-mojo` consumer verification suite.

Runs isolated from source `.mojo` files (using only precompiled `perno_tls.mojoc`
and `perno.mojoc`, zero `-I` source access when installed via `pixi-build-mojo`)
under both `mojo run --Werror` and `mojo build --Werror -O3` (+ `alloc_spy`).
"""

from std.benchmark import keep
from std.collections import Array, List
from std.ffi import OwnedDLHandle
from std.memory import MutPointer, Pointer
from std.os import getenv
from std.sys import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true

from perno import (
    Duration,
    FiberIo,
    RuntimeConfig,
    SockAddr,
    TcpListener,
    TcpStream,
    sim_run,
)
from perno.bytes import BufChain, Bytes
from perno.experimental import LinuxProactorKind, probe_linux_proactor_kind
from perno.spi import (
    DefaultProactor,
    EpollProactor,
    IoUringProactor,
    KqueueProactor,
    Proactor,
    Runtime,
    SimProactor,
    read_exact,
)
from perno_tls import (
    PERNO_TLS_VERSION,
    CertKeyPair,
    MaybeTlsStream,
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
    TlsServerConfig,
    TlsStream,
    TlsVersion,
)
from perno_tls._compat import PERNO_TLS_VERSION as COMPAT_VERSION
from perno_tls.experimental import TlsRuntimeStats, probe_openssl_version_info
from perno_tls.spi import OpenSsl3Backend, SessionCache, TicketKeyRing


comptime _CA_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBjjCCATOgAwIBAgICA+kwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowHTEb
MBkGA1UEAwwSUGVybm8gVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEmN/n03q/e50yAAvWdWwYmONPvS6PI3oQ8bmVwOUeMsjStcPJuU6TxYib
m5Tv7XOD5KVOBcXhVZmJW4pCigA9F6NjMGEwHQYDVR0OBBYEFLKWTilI2zCeh+4v
KC8cx97lOMCfMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMCA0kAMEYCIQC/
kiQpReUby/DLqaSns9ifE89VrJKd3xFSWMcJlRFrPgIhAJylSqV0p+7Nyvt4PiKI
ZJ8iOwDs6Tx+9gpBXO+dbBOJ
-----END CERTIFICATE-----
"""

comptime _INTERM_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBmTCCAT6gAwIBAgICB9EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowJTEj
MCEGA1UEAwwaUGVybm8gVGVzdCBJbnRlcm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARPD3fdkt8A8AdR0EswAa9PCJAU/zecnBauhS78DTZkIsT8
kiZkaPt3WCcehNtlnprryszaPMiqATcjsUKAwFy+o2YwZDAdBgNVHQ4EFgQUbkDv
+Yuy3AjpLP4cD+Tyw9tp8q0wHwYDVR0jBBgwFoAUspZOKUjbMJ6H7i8oLxzH3uU4
wJ8wEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwCgYIKoZIzj0E
AwIDSQAwRgIhALeWkuOM3Pldp481QeK71QHMRoubNqi18YdqkbRJP0PVAiEA0y3w
zT81Zn5s5IyYcGM4d9TnUiSiLdcwxbtJFUS+e3Q=
-----END CERTIFICATE-----
"""

comptime _LEAF_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIB2DCCAX6gAwIBAgICC7kwCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaUGVybm8g
VGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAw
MDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAASTECC7JUfypoua6ONKpbEiE2PodTQdnL9TI3IpC8ImOVyGh3JeKCwpfudf
BtshAzX1QJeGzqY5Bd8K7ehbq5l6o4GuMIGrMB0GA1UdDgQWBBQ963qI0o4MpTFU
8mHiaw/WGnuRKDAfBgNVHSMEGDAWgBRuQO/5i7LcCOks/hwP5PLD22nyrTAJBgNV
HRMEAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATA5BgNV
HREEMjAwgglsb2NhbGhvc3SCC2V4YW1wbGUuY29thwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMAoGCCqGSM49BAMCA0gAMEUCIHKUyA8fYakRPTDuwr6LmQlO70I3Xkdk
BMwtK/Xty805AiEAm7ypfbRaWj5siUBEvP9hTnSim8yUyJTvR/e7KwIaoPA=
-----END CERTIFICATE-----
"""

comptime _KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49
AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs
KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==
-----END EC PRIVATE KEY-----
"""


def _server_chain() -> String:
    return String(_LEAF_PEM) + String(_INTERM_PEM)


def _set_sim_wall_secs(mut io: FiberIo[SimProactor], target_secs: Int64):
    var p = io.proactor_ptr()
    var cur_ns = p[].wall_now_ns()
    var target_ns = target_secs * Int64(1_000_000_000)
    p[].set_wall_clock_skew_ns(target_ns - cur_ns)


def test_consumer_tiers_and_openssl_probe() raises:
    assert_equal(PERNO_TLS_VERSION, COMPAT_VERSION)
    var info = probe_openssl_version_info()
    assert_equal(info.major, UInt32(3))
    assert_true(info.backend_name == "openssl3")

    var stats = TlsRuntimeStats()
    stats.record_handshake(True)
    assert_equal(stats.handshakes_completed, UInt64(1))
    assert_equal(stats.handshakes_resumed, UInt64(1))

    var be = OpenSsl3Backend()
    var sc = SessionCache(be, SessionCacheConfig(max_entries=8))
    assert_equal(sc.capacity(), 8)
    var ring = TicketKeyRing(be)
    assert_equal(ring.total_keys(), 1)


def test_consumer_sim_proactor_tls_and_split() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        _set_sim_wall_secs(io, Int64(1_700_000_000))
        var chain = _server_chain()
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(), _KEY_PEM.as_bytes()
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2")],
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_CA_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("h2")],
                    alpn_required=True,
                ),
            )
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
                    var st = lptr[].accept(io2)
                    var rh, wh = st^.into_split(io2)
                    var buf = Array[UInt8, 32](fill=UInt8(0))
                    read_exact(rh, io2, Span(buf)[0:11])
                    wh.write_all(io2, Span(buf)[0:11])
                    var re = rh^.reunite(wh^)
                    re^.close(io2)

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var info = cli.connection_info()
                assert_equal(info.version, TlsVersion.TLS_1_3)
                assert_true(info.alpn == Optional(String("h2")))
                assert_true(info.peer_verified)

                var ms = MaybeTlsStream[TcpStream].tls(cli^)
                with ms^.closing(io) as m:
                    var ch = BufChain()
                    ch.push(Bytes.from_static("mojoc-"))
                    ch.push(Bytes.from_static("tls!!"))
                    _ = m.write_chain(io, ch)
                    var rx = Array[UInt8, 32](fill=UInt8(0))
                    read_exact(m[], io, Span(rx)[0:11])
                    assert_equal(
                        String(unsafe_from_utf8=Span(rx)[0:11]), "mojoc-tls!!"
                    )
        return True

    assert_true(sim_run(_entry, strict_fds=True).into_value())


trait _LiveRuntimeApp:
    comptime Result: Movable & Deinitable

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Self.Result:
        ...


def _run_live_runtime[
    A: _LiveRuntimeApp
](mut app: A, config: RuntimeConfig = RuntimeConfig()) raises -> A.Result:
    comptime if CompilationTarget.is_linux():
        var kind: LinuxProactorKind
        try:
            kind = probe_linux_proactor_kind(config.proactor_config)
        except err:
            raise err.to_error()
        if kind == LinuxProactorKind.IO_URING:
            with Runtime[IoUringProactor](config) as rt:
                return app.run(rt[])
        with Runtime[EpollProactor](config) as rt:
            return app.run(rt[])
    elif CompilationTarget.is_macos():
        with Runtime[KqueueProactor](config) as rt:
            return app.run(rt[])
    else:
        with Runtime[DefaultProactor](config) as rt:
            return app.run(rt[])


struct _MojocLoopbackApp(_LiveRuntimeApp):
    comptime Result = Bool
    var spy_active: Bool
    var has_non_wp: Bool
    var dl_ptr: MutPointer[OwnedDLHandle, MutUntrackedOrigin]

    def __init__(
        out self,
        spy_active: Bool,
        has_non_wp: Bool,
        dl_ptr: MutPointer[OwnedDLHandle, MutUntrackedOrigin],
    ):
        self.spy_active = spy_active
        self.has_non_wp = has_non_wp
        self.dl_ptr = dl_ptr

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Bool:
        var spy_active = self.spy_active
        var has_non_wp = self.has_non_wp
        var dl_ptr = self.dl_ptr

        def _entry(
            mut io: FiberIo[P],
        ) raises {imm spy_active, imm has_non_wp, var dl_ptr} -> Bool:
            var chain = _server_chain()
            var acceptor = TlsAcceptor(
                TlsServerConfig(
                    CertKeyPair.from_pem_bytes(
                        chain.as_bytes(), _KEY_PEM.as_bytes()
                    ),
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                )
            )
            var roots = RootCertStore.empty()
            _ = roots.add_pem_bytes(_CA_PEM.as_bytes())
            var connector = TlsConnector(
                TlsClientConfig(
                    root_store=Optional(roots^),
                    session_cache=SessionCacheConfig(
                        max_entries=8,
                        ttl=Duration.secs(60),
                        mode=SessionCacheMode.SHARED,
                    ),
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                )
            )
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
                            var buf = Array[UInt8, 256](fill=UInt8(0))
                            while True:
                                var n = s.read(io2, Span(buf))
                                if n == 0:
                                    break
                                s.write_all(io2, Span(buf)[0:n])

                    grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

                    var cli = connector.connect_addr(io, addr, "localhost")
                    with cli^.closing(io) as c:
                        var tx = Array[UInt8, 256](fill=UInt8(0x4B))
                        var rx = Array[UInt8, 256](fill=UInt8(0))
                        for _ in range(8):
                            c.write_all(io, Span(tx))
                            read_exact(c[], io, Span(rx))

                        if spy_active:
                            var f_reset = dl_ptr[].get_function[NoneType](
                                "perno_alloc_spy_reset"
                            )
                            var f_count = dl_ptr[].get_function[UInt64](
                                "perno_alloc_spy_count"
                            )
                            f_reset()
                            var probe = List[UInt8](capacity=16)
                            probe.append(UInt8(1))
                            keep(probe.unsafe_ptr())
                            assert_true(f_count() > UInt64(0))
                            _ = probe^

                            f_reset()
                            for _ in range(16):
                                c.write_all(io, Span(tx))
                                read_exact(c[], io, Span(rx))
                            if has_non_wp:
                                var f_non_wp = dl_ptr[].get_function[UInt64](
                                    "perno_alloc_spy_non_ossl_wpacket_count"
                                )
                                assert_equal(f_non_wp(), UInt64(0))
                            assert_true(f_count() <= UInt64(16 * 8))
            return True

        return rt.run_fiber(_entry)


def test_consumer_live_loopback_and_alloc_spy() raises:
    var dl = OwnedDLHandle()
    var spy_active = dl.check_symbol(
        "perno_alloc_spy_count"
    ) and dl.check_symbol("perno_alloc_spy_reset")
    if getenv("PERNO_REQUIRE_ALLOC_SPY", "") == "1":
        assert_true(
            spy_active,
            "PERNO_REQUIRE_ALLOC_SPY=1 set but alloc_spy symbols are missing",
        )

    var has_non_wp = dl.check_symbol("perno_alloc_spy_non_ossl_wpacket_count")
    var dl_ptr = Pointer(to=dl).unsafe_origin_cast[MutUntrackedOrigin]()
    var app = _MojocLoopbackApp(spy_active, has_non_wp, dl_ptr)
    assert_true(_run_live_runtime(app, RuntimeConfig(num_p_shards=1)))
    _ = dl^


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
