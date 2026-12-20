"""Example 6: Hermetic Deterministic Simulation Testing (`SimProactor`, `strict_fds=True`, virtual clock & `probe_idle_healthy`)."""

from std.collections import Array
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, sim_run
from perno.bytes import Bytes
from perno.spi import SimProactor, read_exact
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConnector,
    TlsListener,
    TlsServerConfig,
)

# ---------------------------------------------------------------------------
# Loopback demo certificates only — DO NOT USE IN PRODUCTION.
# Self-signed ECDSA P-256 fixtures (valid 2020-01-01..2040-01-01, CN=localhost).
# ---------------------------------------------------------------------------

comptime _DEMO_VALID_NOT_BEFORE_SECS: Int64 = 1_577_836_800  # 2020-01-01T00:00:00Z

comptime _DEMO_CA_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _DEMO_INTERMEDIATE_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _DEMO_SERVER_LEAF_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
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

comptime _DEMO_SERVER_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFNYPXwcBruEiiuQlrRmlaRsJz9/mJY3klTVWrBmb+W4oAoGCCqGSM49
AwEHoUQDQgAEkxAguyVH8qaLmujjSqWxIhNj6HU0HZy/UyNyKQvCJjlchodyXigs
KX7nXwbbIQM19UCXhs6mOQXfCu3oW6uZeg==
-----END EC PRIVATE KEY-----
"""


def _demo_server_chain_pem() -> String:
    return String(_DEMO_SERVER_LEAF_CERT_PEM) + String(
        _DEMO_INTERMEDIATE_CERT_PEM
    )


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # Pin virtual wall clock inside the certificate's 2020..2040 validity window
        var p = io.proactor_ptr()
        var target_ns = (_DEMO_VALID_NOT_BEFORE_SECS + 10_000) * Int64(
            1_000_000_000
        )
        p[].set_wall_clock_skew_ns(target_ns - p[].wall_now_ns())

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    _demo_server_chain_pem().as_bytes(),
                    _DEMO_SERVER_KEY_PEM.as_bytes(),
                )
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(root_store=Optional(roots^))
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with io.scope() as grp:

            def _srv(mut io2: FiberIo[SimProactor], var l: TlsListener) raises:
                with l^.closing(io2) as srv_listener:
                    var st = srv_listener.accept(io2)
                    with st^.closing(io2) as s:
                        var buf = Array[UInt8, 16](fill=UInt8(0))
                        read_exact(s[], io2, Span(buf)[0:7])
                        s.write_all(io2, Span(buf)[0:7])

            grp[].spawn(io, listener^, _srv, usable_stack_bytes=262144)

            var cli = connector.connect_addr(io, addr, "localhost")
            with cli^.closing(io) as c:
                io.sleep(Duration.ms(10))
                # Non-blocking idle health check works identically under SimProactor DST
                assert_true(c.probe_idle_healthy(io))
                c.write_all(io, Bytes.from_static("dst-sim").as_span())
                var rbuf = Array[UInt8, 16](fill=UInt8(0))
                read_exact(c[], io, Span(rbuf)[0:7])
                assert_equal(
                    String(unsafe_from_utf8=Span(rbuf)[0:7]), "dst-sim"
                )
                print(
                    "tls_dst_sim received:",
                    String(unsafe_from_utf8=Span(rbuf)[0:7]),
                )
        return True

    var res = sim_run(_entry, strict_fds=True)
    print("tls_dst_sim zero_leaks=", res.zero_leaks)
    _ = res^.into_value()
