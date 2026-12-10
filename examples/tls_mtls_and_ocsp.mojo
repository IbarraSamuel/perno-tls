"""Example 4: Mutual TLS (`ClientAuthMode.REQUIRED`) with RFC 4514 DN + full `peer_cert_chain_der` inspection and OCSP stapling."""

from std.collections import Array
from std.memory import MutPointer
from std.testing import assert_equal, assert_true

from perno import FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.spi import DefaultProactor, read_exact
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
from tests.support.test_certs import (
    CA_CERT_PEM,
    CLIENT_CERT_PEM,
    CLIENT_KEY_PEM,
    SERVER_KEY_PEM,
    sample_ocsp_der,
    server_chain_pem,
)


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var srv_pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
        var client_ca = RootCertStore.empty()
        _ = client_ca.add_pem_bytes(CA_CERT_PEM.as_bytes())

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                srv_pair^,
                client_auth=ClientAuthMode.REQUIRED,
                client_ca_store=Optional(client_ca^),
                ocsp_response=Optional(OcspResponse(sample_ocsp_der())),
            )
        )

        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var cli_pair = CertKeyPair.from_pem_bytes(
            CLIENT_CERT_PEM.as_bytes(), CLIENT_KEY_PEM.as_bytes()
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

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server(
                    mut io2: FiberIo[DefaultProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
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

                grp[].spawn(io, lp, _server, usable_stack_bytes=262144)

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
