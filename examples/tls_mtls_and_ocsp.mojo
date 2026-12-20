"""Example 4: Mutual TLS (`ClientAuthMode.REQUIRED`) with RFC 4514 DN + full `peer_cert_chain_der` inspection and OCSP stapling."""

from std.collections import Array
from std.testing import assert_equal, assert_true

from perno import FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.spi import read_exact
from perno_tls import (
    CertKeyPair,
    ClientAuthMode,
    OcspResponse,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConnector,
    TlsListener,
    TlsServerConfig,
)

# ---------------------------------------------------------------------------
# Loopback demo certificates only — DO NOT USE IN PRODUCTION.
# Self-signed ECDSA P-256 fixtures (valid 2020-01-01..2040-01-01).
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

comptime _DEMO_CLIENT_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBlTCCATygAwIBAgICD6EwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowFzEV
MBMGA1UEAwwMcGVybm8tY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
3ehA70ZbECpA64wkOiczNbL8TjwV4Jio4yZIKff3tf2Foc1EdOZzIUVqW/BuHquf
s51BQrmv0bM4sjshr5KTyqNyMHAwHQYDVR0OBBYEFGu9z9zmY5T/ScIt84a32c1T
hKtIMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMAkGA1UdEwQCMAAw
DgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMC
A0cAMEQCIFp2bOHNOHuDeErCYDQPoHH99Z05q+W5blUGTD10DoekAiB+h+wTA8L5
pPOkCnPFto/d2Ieort6qKUB9yv9x29oZnA==
-----END CERTIFICATE-----
"""

comptime _DEMO_CLIENT_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIPtSjceh0t/IKnRSN53+eYek3LgpQInssvTWhGW02QMEoAoGCCqGSM49
AwEHoUQDQgAE3ehA70ZbECpA64wkOiczNbL8TjwV4Jio4yZIKff3tf2Foc1EdOZz
IUVqW/BuHqufs51BQrmv0bM4sjshr5KTyg==
-----END EC PRIVATE KEY-----
"""


def _demo_server_chain_pem() -> String:
    return String(_DEMO_SERVER_LEAF_CERT_PEM) + String(
        _DEMO_INTERMEDIATE_CERT_PEM
    )


def _demo_ocsp_staple_der() -> List[UInt8]:
    # Minimal RFC 6960 DER OCSPResponse (SEQUENCE { ENUMERATED successful(0) })
    return [UInt8(0x30), 0x03, 0x0A, 0x01, 0x00]


def main() raises:
    def _entry(mut io: FiberIo[]) raises -> Bool:
        var srv_pair = CertKeyPair.from_pem_bytes(
            _demo_server_chain_pem().as_bytes(),
            _DEMO_SERVER_KEY_PEM.as_bytes(),
        )
        var client_ca = RootCertStore.empty()
        _ = client_ca.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                srv_pair^,
                client_auth=ClientAuthMode.REQUIRED,
                client_ca_store=Optional(client_ca^),
                ocsp_response=Optional(OcspResponse(_demo_ocsp_staple_der())),
            )
        )

        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var cli_pair = CertKeyPair.from_pem_bytes(
            _DEMO_CLIENT_CERT_PEM.as_bytes(), _DEMO_CLIENT_KEY_PEM.as_bytes()
        )
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                client_cert=Optional(cli_pair^),
            )
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with io.scope() as grp:

            def _server(mut io2: FiberIo[], var l: TlsListener) raises:
                with l^.closing(io2) as srv_listener:
                    var st = srv_listener.accept(io2)
                    with st^.closing(io2) as srv:
                        var s_info = srv.connection_info()
                        assert_true(s_info.peer_verified)
                        assert_true(len(s_info.peer_cert_chain_der) >= 1)
                        print(
                            "tls_mtls_and_ocsp server verified=",
                            s_info.peer_verified,
                            "subject=",
                            s_info.peer_subject.or_else("none"),
                            "issuer=",
                            s_info.peer_issuer.or_else("none"),
                            "chain_len=",
                            len(s_info.peer_cert_chain_der),
                        )
                        var buf = Array[UInt8, 16](fill=UInt8(0))
                        var n = srv.read(io2, Span(buf))
                        if n > 0:
                            srv.write_all(io2, Span(buf)[0:n])

            grp[].spawn(io, listener^, _server, usable_stack_bytes=262144)

            var st = connector.connect_addr(io, addr, "localhost")
            with st^.closing(io) as cli:
                cli.write_all(io, Bytes.from_static("mtls-ok").as_span())
                var rbuf = Array[UInt8, 16](fill=UInt8(0))
                read_exact(cli[], io, Span(rbuf)[0:7])
                var c_info = cli.connection_info()
                assert_equal(len(c_info.peer_cert_chain_der), 2)
                print(
                    "tls_mtls_and_ocsp client cipher=",
                    c_info.cipher_name,
                    "server_subject=",
                    c_info.peer_subject.or_else("none"),
                    "server_chain_len=",
                    len(c_info.peer_cert_chain_der),
                )
        return True

    _ = run(_entry)
