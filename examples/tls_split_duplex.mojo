"""Example 5: Full-duplex `into_split(io)` (`TlsReadHalf` / `TlsWriteHalf`) with concurrent TLS 1.3 `key_update`."""

from std.collections import Array
from std.memory import MutPointer

from perno import FiberIo, SockAddr, run
from perno.bytes import Bytes
from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.proactor import DefaultProactor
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
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


comptime _MSG_BYTES: Int = 16 * 1024


def main() raises:
    def _entry(mut io: FiberIo[DefaultProactor]) raises -> Bool:
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    server_chain_pem().as_bytes(), SERVER_KEY_PEM.as_bytes()
                ),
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
                    var st = lptr[].accept(io2)
                    var rh, wh = st^.into_split(io2)
                    with io2.scope() as sgrp:

                        def _srv_writer(
                            mut io3: FiberIo[DefaultProactor],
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

                grp[].spawn(io, lp, _server, usable_stack_bytes=262144)

                var cli = connector.connect_addr(io, addr, "localhost")
                var cr, cw = cli^.into_split(io)
                with io.scope() as cgrp:

                    def _cli_writer(
                        mut io3: FiberIo[DefaultProactor],
                        var w: TlsWriteHalf[OwnedReadHalf, OwnedWriteHalf],
                    ) raises:
                        with w^.closing(io3) as wg:
                            var pat = Bytes.from_static("fedcba9876543210")
                            var sent = 0
                            while sent < _MSG_BYTES:
                                wg.write_all(io3, pat.as_span())
                                sent += len(pat)

                    cgrp[].spawn(
                        io, cw^, _cli_writer, usable_stack_bytes=262144
                    )
                    with cr^.closing(io) as rg:
                        var buf = Array[UInt8, 1024](fill=UInt8(0))
                        var got = 0
                        while got < _MSG_BYTES:
                            var n = rg.read(io, Span(buf))
                            if n == 0:
                                break
                            got += n
                        print("tls_split_duplex full-duplex bytes=", got)
        return True

    _ = run(_entry)
