"""Example 3: Multi-domain SNI routing (`*.example.com` + exact), shared `TlsAcceptor.copy()` live `.reload()`, and `TicketKey.generate()` rotation."""

from std.collections import Array, List
from std.memory import MutPointer
from std.testing import assert_equal

from perno import FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.spi import DefaultProactor, read_exact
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
from tests.support.test_certs import (
    ALT_CERT_PEM,
    ALT_KEY_PEM,
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    WILDCARD_KEY_PEM,
    server_chain_pem,
    wildcard_chain_pem,
)


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var default_pair = CertKeyPair.from_pem_bytes(
            server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
        )
        var wildcard_pair = CertKeyPair.from_pem_bytes(
            wildcard_chain_pem().as_bytes(), WILDCARD_KEY_PEM.as_bytes()
        )
        var alt_pair = CertKeyPair.from_pem_bytes(
            ALT_CERT_PEM.as_bytes(), ALT_KEY_PEM.as_bytes()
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
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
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

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _server(
                    mut io2: FiberIo[DefaultProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    for _ in range(2):
                        var st = lptr[].accept(io2)
                        with st^.closing(io2) as s:
                            var buf = Array[UInt8, 16](fill=UInt8(0))
                            var n = s.read(io2, Span(buf))
                            if n > 0:
                                s.write_all(io2, Span(buf)[0:n])

                grp[].spawn(io, lp, _server, usable_stack_bytes=262144)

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
                        tls_config=TlsConfig(
                            preset=TlsProtocolPreset.TLS_1_3_ONLY
                        ),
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
