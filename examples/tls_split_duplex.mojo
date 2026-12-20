"""Example 5: Slab-backed full-duplex `into_split(io)` (`TlsReadHalf` / `TlsWriteHalf`), `write_chain_with`, TLS 1.3 `key_update`, and `reunite()`."""

from std.collections import Array
from std.testing import assert_equal

from perno import Duration, FiberIo, SockAddr, run
from perno.bytes import BufChain, Bytes
from perno.spi import OwnedReadHalf, OwnedWriteHalf, read_exact
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsListener,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsWriteHalf,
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


comptime _MSG_BYTES: Int = 16 * 1024


def main() raises:
    def _entry(mut io: FiberIo[]) raises -> Bool:
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    _demo_server_chain_pem().as_bytes(),
                    _DEMO_SERVER_KEY_PEM.as_bytes(),
                ),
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
                    var st = srv_listener.accept(io2)
                    var rh, wh = st^.into_split(io2)
                    with io2.scope() as sgrp:

                        def _srv_writer(
                            mut io3: FiberIo[],
                            var w: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                        ) raises:
                            with w^.closing(io3) as wg:
                                var pat = Bytes.from_static("0123456789abcdef")
                                var sent = 0
                                while sent < _MSG_BYTES // 2:
                                    wg.write_all(io3, pat.as_span())
                                    sent += len(pat)
                                wg[].key_update(io3, request_peer_update=True)
                                while sent < _MSG_BYTES:
                                    wg.write_all(io3, pat.as_span())
                                    sent += len(pat)

                        sgrp[].spawn(
                            io2, wh^, _srv_writer, usable_stack_bytes=262144
                        )
                        with rh^.closing(io2) as rg:
                            var buf = Array[UInt8, 1024](fill=UInt8(0))
                            var got = 0
                            while got < _MSG_BYTES:
                                var n = rg.read(io2, Span(buf))
                                if n == 0:
                                    break
                                got += n

                    # Second short connection demonstrating slab-backed into_split(io) -> reunite()
                    var st2 = srv_listener.accept(io2)
                    var rh2, wh2 = st2^.into_split(io2)
                    var b2 = Array[UInt8, 8](fill=UInt8(0))
                    read_exact(rh2, io2, Span(b2)[0:7])
                    var ch2 = BufChain()
                    ch2.push(Bytes.copy_from(Span(b2)[0:4]))
                    ch2.push(Bytes.copy_from(Span(b2)[4:7]))
                    _ = wh2.write_chain_with(
                        io2, ch2, timeout=Optional(Duration.secs(5))
                    )
                    var reunited = rh2^.reunite(wh2^)
                    reunited^.close(io2)

            grp[].spawn(io, listener^, _server, usable_stack_bytes=262144)

            var cli = connector.connect_addr(io, addr, "localhost")
            var cr, cw = cli^.into_split(io)
            with io.scope() as cgrp:

                def _cli_writer(
                    mut io3: FiberIo[],
                    var w: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                ) raises:
                    with w^.closing(io3) as wg:
                        var pat = Bytes.from_static("fedcba9876543210")
                        var sent = 0
                        while sent < _MSG_BYTES:
                            wg.write_all(io3, pat.as_span())
                            sent += len(pat)

                cgrp[].spawn(io, cw^, _cli_writer, usable_stack_bytes=262144)
                with cr^.closing(io) as rg:
                    var buf = Array[UInt8, 1024](fill=UInt8(0))
                    var got = 0
                    while got < _MSG_BYTES:
                        var n = rg.read(io, Span(buf))
                        if n == 0:
                            break
                        got += n
                    assert_equal(got, _MSG_BYTES)
                    print("tls_split_duplex full-duplex bytes=", got)

            # Reunite demonstration on client side
            var cli2 = connector.connect_addr(io, addr, "localhost")
            var cr2, cw2 = cli2^.into_split(io)
            cw2.write_all(io, Bytes.from_static("reunite").as_span())
            var rx2 = Array[UInt8, 8](fill=UInt8(0))
            read_exact(cr2, io, Span(rx2)[0:7])
            assert_equal(String(unsafe_from_utf8=Span(rx2)[0:7]), "reunite")
            var cli_reunited = cr2^.reunite(cw2^)
            cli_reunited^.close(io)
            print("tls_split_duplex reunite=ok")
        return True

    _ = run(_entry)
