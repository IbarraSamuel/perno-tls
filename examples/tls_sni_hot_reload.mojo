"""Example 3: Multi-domain SNI routing (`*.example.com` + exact), shared `TlsAcceptor.copy()` live `.reload()`, and `TicketKey.generate()` rotation."""

from std.collections import Array, List
from std.testing import assert_equal

from perno import FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.spi import read_exact
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SniEntry,
    StaticCertResolver,
    TicketKey,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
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

comptime _DEMO_WILDCARD_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBuzCCAWGgAwIBAgICC7owCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaUGVybm8g
VGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAw
MDAwWjAYMRYwFAYDVQQDDA0qLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAELlkEG8Amz0V4N20OR1GKBXFong4zvCzoF2Ar9p2cW1IFDyLXY+Nv
uMaYC/44II6vLbNVSVrtO3e5RgjD3zhI2qOBjTCBijAdBgNVHQ4EFgQUSjMD0IKW
dNEBHZ2eu0lrzR580nIwHwYDVR0jBBgwFoAUbkDv+Yuy3AjpLP4cD+Tyw9tp8q0w
CQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
GAYDVR0RBBEwD4INKi5leGFtcGxlLmNvbTAKBggqhkjOPQQDAgNIADBFAiEAlArk
QX722PCBLn/r3GOtYAQkqh8ps49F+7FR1det0uQCIA04vqQ6pB23jXxLiTCdvkFS
rGcx+MY5RPsfYcH4w73S
-----END CERTIFICATE-----
"""

comptime _DEMO_WILDCARD_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKnaJn4tKrHzr/C7o+LwiIbJ4lHizSubGZhn9sO75sP4oAoGCCqGSM49
AwEHoUQDQgAELlkEG8Amz0V4N20OR1GKBXFong4zvCzoF2Ar9p2cW1IFDyLXY+Nv
uMaYC/44II6vLbNVSVrtO3e5RgjD3zhI2g==
-----END EC PRIVATE KEY-----
"""

comptime _DEMO_ALT_CERT_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBtjCCAVugAwIBAgICC7swCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowGTEX
MBUGA1UEAwwOYXBpLnBlcm5vLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AAQ2nENwjFbalrpBWhFanc1CGfAPAAU4ylyJ33yh3XRAnTDXQEFW871XTQDw4D/p
pfsxGs/1WutXiyaZ9Wh+/Q7Co4GOMIGLMB0GA1UdDgQWBBTB7ZxOVhVMcd4WVY+z
eQ5Rbc9zJTAfBgNVHSMEGDAWgBSylk4pSNswnofuLygvHMfe5TjAnzAJBgNVHRME
AjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAZBgNVHREE
EjAQgg5hcGkucGVybm8udGVzdDAKBggqhkjOPQQDAgNJADBGAiEApev1t9M5q58q
EqG53zPaAfSSc5Fgd8x93pcoTt+HhnACIQDbHWxzq1k4EW1EdzNccOWeZoArDukp
h0UxGws/rNfw7w==
-----END CERTIFICATE-----
"""

comptime _DEMO_ALT_KEY_PEM: StaticString = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDmAspfXGq5iwaZEXkguLfZgB7tMhbahXXr5DI1zV6mxoAoGCCqGSM49
AwEHoUQDQgAENpxDcIxW2pa6QVoRWp3NQhnwDwAFOMpcid98od10QJ0w10BBVvO9
V00A8OA/6aX7MRrP9VrrV4smmfVofv0Owg==
-----END EC PRIVATE KEY-----
"""


def _demo_server_chain_pem() -> String:
    return String(_DEMO_SERVER_LEAF_CERT_PEM) + String(
        _DEMO_INTERMEDIATE_CERT_PEM
    )


def _demo_wildcard_chain_pem() -> String:
    return String(_DEMO_WILDCARD_CERT_PEM) + String(_DEMO_INTERMEDIATE_CERT_PEM)


def main() raises:
    def _entry(mut io: FiberIo[]) raises -> Bool:
        var default_pair = CertKeyPair.from_pem_bytes(
            _demo_server_chain_pem().as_bytes(),
            _DEMO_SERVER_KEY_PEM.as_bytes(),
        )
        var wildcard_pair = CertKeyPair.from_pem_bytes(
            _demo_wildcard_chain_pem().as_bytes(),
            _DEMO_WILDCARD_KEY_PEM.as_bytes(),
        )
        var alt_pair = CertKeyPair.from_pem_bytes(
            _DEMO_ALT_CERT_PEM.as_bytes(), _DEMO_ALT_KEY_PEM.as_bytes()
        )

        var entries = List[SniEntry]()
        entries.append(SniEntry("*.example.com", wildcard_pair^))
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                default_pair.copy(),
                sni_entries=entries^,
                tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
            )
        )

        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(_DEMO_CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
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
                        with st^.closing(io2) as s:
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            var n = s.read(io2, Span(buf))
                            if n > 0:
                                s.write_all(io2, Span(buf)[0:n])

            grp[].spawn(io, listener^, _server, usable_stack_bytes=262144)

            # 1. Wildcard SNI match (*.example.com)
            var s1 = connector.connect_addr(io, addr, "api.example.com")
            with s1^.closing(io) as c1:
                c1.write_all(io, Bytes.from_static("sni1").as_span())
                var r1 = Array[UInt8, 8](fill=UInt8(0))
                read_exact(c1[], io, Span(r1)[0:4])
                assert_equal(c1.server_name().value(), "api.example.com")
                print(
                    "tls_sni_hot_reload 1 sni=",
                    c1.server_name().value(),
                )

            # 2. Hot-reload SNI table via StaticCertResolver + rotate TicketKey live
            # (`TlsAcceptor.copy()` inside `listener` observes the reload immediately!)
            var resolver = StaticCertResolver(default_pair^)
            resolver.add_entry("api.perno.test", alt_pair^)
            acceptor.reload(
                TlsServerConfig.from_resolver(
                    resolver,
                    tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
                )
            )
            acceptor.rotate_ticket_keys(TicketKey.generate())

            var s2 = connector.connect_addr(io, addr, "api.perno.test")
            with s2^.closing(io) as c2:
                c2.write_all(io, Bytes.from_static("sni2").as_span())
                var r2 = Array[UInt8, 8](fill=UInt8(0))
                read_exact(c2[], io, Span(r2)[0:4])
                assert_equal(c2.server_name().value(), "api.perno.test")
                print(
                    "tls_sni_hot_reload 2 sni=",
                    c2.server_name().value(),
                )
        return True

    _ = run(_entry)
