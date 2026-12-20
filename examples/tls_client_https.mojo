"""Example 2: HTTPS client over `MaybeTlsStream` with ALPN, `write_chain_with`, `probe_idle_healthy`, and session resumption."""

from std.collections import Array
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, TcpStream, run
from perno.bytes import BufChain, Bytes
from perno.spi import read_exact
from perno_tls import (
    CertKeyPair,
    MaybeTlsStream,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsServerConfig,
)

# ---------------------------------------------------------------------------
# Loopback demo certificates only — DO NOT USE IN PRODUCTION.
# Self-signed ECDSA P-256 fixtures (valid 2020-01-01..2040-01-01, CN=localhost).
# ---------------------------------------------------------------------------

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
    def _entry(mut io: FiberIo[]) raises -> Bool:
        var chain = _demo_server_chain_pem()
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(), _DEMO_SERVER_KEY_PEM.as_bytes()
                ),
                tls_config=TlsConfig(
                    alpn_protocols=[String("http/1.1"), String("h2")]
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                session_cache=SessionCacheConfig(
                    max_entries=16, mode=SessionCacheMode.SHARED
                ),
                tls_config=TlsConfig(
                    alpn_protocols=[String("http/1.1")], alpn_required=True
                ),
            )
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with io.scope() as grp:

            def _server(mut io2: FiberIo[], var l: TlsListener) raises:
                with l^.closing(io2) as srv_listener:
                    for _ in range(2):
                        var st = srv_listener.accept(io2)
                        with st^.closing(io2) as srv:
                            var req = Array[UInt8, 128](fill=UInt8(0))
                            while True:
                                var n = srv.read(io2, Span(req))
                                if n == 0:
                                    break
                                var resp = Bytes.from_static(
                                    "HTTP/1.1 200 OK\r\nContent-Length:"
                                    " 2\r\n\r\nok"
                                )
                                srv.write_all(io2, resp.as_span())

            grp[].spawn(io, listener^, _server, usable_stack_bytes=262144)

            for i in range(2):
                var tls = connector.connect_addr(
                    io,
                    addr,
                    "localhost",
                    timeout=Optional(Duration.secs(5)),
                )
                var conn = MaybeTlsStream[TcpStream].tls(tls^)
                with conn^.closing(io) as cli:
                    assert_equal(cli.selected_alpn().value(), "http/1.1")
                    # Request 1 via zero-alloc coalesced write_chain_with
                    var req = BufChain()
                    req.push(Bytes.from_static("GET / HTTP/1.1\r\n"))
                    req.push(Bytes.from_static("Host: localhost\r\n\r\n"))
                    _ = cli.write_chain_with(
                        io, req, timeout=Optional(Duration.secs(5))
                    )
                    var resp_len = len(
                        Bytes.from_static(
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        )
                    )
                    var resp = Array[UInt8, 64](fill=UInt8(0))
                    read_exact(cli[], io, Span(resp)[0:resp_len])

                    # Keep-alive health check (absorbs TLS 1.3 NewSessionTicket silently)
                    assert_true(cli.probe_idle_healthy(io))
                    var req2 = BufChain()
                    req2.push(Bytes.from_static("GET /ping HTTP/1.1\r\n"))
                    req2.push(Bytes.from_static("Host: localhost\r\n\r\n"))
                    _ = cli.write_chain_with(
                        io, req2, timeout=Optional(Duration.secs(5))
                    )
                    read_exact(cli[], io, Span(resp)[0:resp_len])

                    print(
                        "tls_client_https conn=",
                        i,
                        "resumed=",
                        cli.is_resumed(),
                        "alpn=",
                        cli.selected_alpn().value(),
                    )
        return True

    _ = run(_entry)
