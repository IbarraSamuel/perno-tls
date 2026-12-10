"""Example 2: HTTPS client over `MaybeTlsStream` with ALPN, `write_chain_with`, `probe_idle_healthy`, and session resumption."""

from std.collections import Array
from std.memory import MutPointer
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, TcpStream, run
from perno.bytes import BufChain, Bytes
from perno.spi import DefaultProactor, read_exact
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
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var chain = server_chain_pem()
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
                ),
                tls_config=TlsConfig(
                    alpn_protocols=[String("http/1.1"), String("h2")]
                ),
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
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

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server(
                    mut io2: FiberIo[DefaultProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    for _ in range(2):
                        var st = lptr[].accept(io2)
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

                grp[].spawn(io, lp, _server, usable_stack_bytes=262144)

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
