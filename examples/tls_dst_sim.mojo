"""Example 6: Hermetic Deterministic Simulation Testing (`SimProactor`, `strict_fds=True`, virtual clock & `probe_idle_healthy`)."""

from std.collections import Array
from std.memory import MutPointer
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
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    VALID_NOT_BEFORE_SECS,
    server_chain_pem,
)


def main() raises:
    def _entry(mut io: FiberIo[SimProactor]) raises -> Bool:
        # Pin virtual wall clock inside the certificate's 2020..2040 validity window
        var p = io.proactor_ptr()
        var target_ns = (VALID_NOT_BEFORE_SECS + 10_000) * Int64(1_000_000_000)
        p[].set_wall_clock_skew_ns(target_ns - p[].wall_now_ns())

        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
                )
            )
        )
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
        var connector = TlsConnector(
            TlsClientConfig(root_store=Optional(roots^))
        )

        var listener = TlsListener.bind(
            io, SockAddr.loopback(0), acceptor.copy()
        )
        var addr = listener.local_addr()

        with listener^.closing(io) as l:
            var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
            with io.scope() as grp:

                def _srv(
                    mut io2: FiberIo[SimProactor],
                    var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
                ) raises:
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var buf = Array[UInt8, 16](fill=UInt8(0))
                        read_exact(s[], io2, Span(buf)[0:7])
                        s.write_all(io2, Span(buf)[0:7])

                grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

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
