"""Example 1: Async TLS 1.3 echo server & client using `TlsListener`, `TlsIncoming`, `TlsConnector`, and `ClosingTlsStream`."""

from std.collections import Array
from std.testing import assert_equal

from perno import Duration, FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.spi import read_exact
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
)

from _demo_certs import (
    DEMO_CA_CERT_PEM,
    DEMO_SERVER_KEY_PEM,
    demo_server_chain_pem,
)


def main() raises:
    def _entry(mut io: FiberIo[]) raises -> Bool:
        var chain = demo_server_chain_pem()
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(), DEMO_SERVER_KEY_PEM.as_bytes()
                ),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("echo/1")],
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(DEMO_CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(
                root_store=Optional(roots^),
                tls_config=TlsConfig(
                    preset=TlsProtocolPreset.TLS_1_3_ONLY,
                    alpn_protocols=[String("echo/1")],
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
                    var inc, peer = srv_listener.accept_incoming(io2)
                    _ = peer
                    with inc^.handshake_closing(io2) as srv:
                        var buf = Array[UInt8, 256](fill=UInt8(0))
                        while True:
                            var n = srv.read_with(
                                io2,
                                Span(buf),
                                timeout=Optional(Duration.secs(5)),
                            )
                            if n == 0:
                                break
                            srv.write_all(io2, Span(buf)[0:n])

            grp[].spawn(io, listener^, _server, usable_stack_bytes=262144)

            var stream = connector.connect_addr(
                io, addr, "localhost", timeout=Optional(Duration.secs(5))
            )
            with stream^.closing(io) as cli:
                assert_equal(cli.selected_alpn().value(), "echo/1")
                var msg = Bytes.from_static("hello from tls_echo!")
                cli.write_all(io, msg.as_span())
                var reply = Array[UInt8, 32](fill=UInt8(0))
                read_exact(cli[], io, Span(reply)[0 : len(msg)])
                print(
                    "tls_echo received:",
                    String(unsafe_from_utf8=Span(reply)[0 : len(msg)]),
                    "alpn=",
                    cli.selected_alpn().value(),
                )
        return True

    _ = run(_entry)
