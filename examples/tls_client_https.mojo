"""Example 2: TLS client with ALPN, `BufChain` request coalescing, and session resumption."""

from std.collections import Array
from std.memory import MutPointer

from perno import FiberIo, SockAddr, run
from perno.bytes import BufChain, Bytes
from perno.io.stream import read_exact
from perno.proactor import DefaultProactor
from perno_tls import (
    CertKeyPair,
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
                            var n = srv.read(io2, Span(req))
                            if n > 0:
                                var resp = Bytes.from_static(
                                    "HTTP/1.1 200 OK\r\nContent-Length:"
                                    " 2\r\n\r\nok"
                                )
                                srv.write_all(io2, resp.as_span())

                grp[].spawn(io, lp, _server, usable_stack_bytes=262144)

                for i in range(2):
                    var st = connector.connect_addr(io, addr, "localhost")
                    with st^.closing(io) as cli:
                        var info = cli.connection_info()
                        var req = BufChain()
                        req.push(Bytes.from_static("GET / HTTP/1.1\r\n"))
                        req.push(Bytes.from_static("Host: localhost\r\n\r\n"))
                        _ = cli.write_chain(io, req)
                        var resp = Array[UInt8, 64](fill=UInt8(0))
                        read_exact(cli[], io, Span(resp)[0:38])
                        print(
                            "tls_client_https conn=",
                            i,
                            "resumed=",
                            info.resumed,
                            "alpn=",
                            info.alpn.or_else("none"),
                        )
        return True

    _ = run(_entry)
