"""Comparative Mojo benchmark for `perno-tls` vs plain `TcpStream` (`pixi run bench-tls`).

Measures the three comparative workloads matching `bench/bench_openssl_c.c`:
  1. Bulk streaming throughput (16 KiB & 64 KiB chunks):
     - plain `TcpStream`
     - `perno-tls` `TlsStream[TcpStream]` (`write_all` + `BIO_nread0`/`BIO_nwrite0`)
     - `perno-tls` `TlsStream[TcpStream]` (`BufChain` coalescing via `write_chain`, 4x4 KiB / 4x16 KiB segments)
  2. Small-payload ping-pong latency (64 B & 1024 B, p50 / p95 / p99 / min / mean / max):
     - plain `TcpStream`
     - `perno-tls` `TlsStream[TcpStream]`
  3. Handshake latency (full TLS 1.3 vs resumed TLS 1.3 session ticket):
     - `handshake_only` (`TlsConnector.connect` over already-connected `TcpStream`)
     - `tcp_plus_handshake` (`TlsConnector.connect_addr`)
"""

from std.collections import Array, List
from std.memory import MutPointer
from std.time import perf_counter_ns

from perno import (
    Duration,
    FiberIo,
    SockAddr,
    TcpListener,
    TcpStream,
    run,
)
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
    TlsProtocolPreset,
    TlsServerConfig,
)
from tests.support.test_certs import (
    CA_CERT_PEM,
    SERVER_KEY_PEM,
    server_chain_pem,
)


comptime BULK_BYTES: Int = 16 * 1024 * 1024  # 16 MiB (matches bench_openssl_c --bulk-mb 16)
comptime PING_WARMUP: Int = 200
comptime PING_ITERS: Int = 1000
comptime HS_WARMUP: Int = 30
comptime HS_ITERS: Int = 200


def _print_latency_stats(label: StaticString, mut samples: List[UInt64]):
    var n = len(samples)
    if n == 0:
        return
    sort(samples)
    var total: UInt64 = 0
    for i in range(n):
        total += samples[i]
    var idx50 = (n * 50) // 100
    var idx95 = (n * 95) // 100
    var idx99 = (n * 99) // 100
    if idx50 >= n:
        idx50 = n - 1
    if idx95 >= n:
        idx95 = n - 1
    if idx99 >= n:
        idx99 = n - 1
    print(
        label,
        " n=",
        n,
        " min=",
        Float64(samples[0]) / 1000.0,
        "us  mean=",
        Float64(total) / Float64(n) / 1000.0,
        "us  p50=",
        Float64(samples[idx50]) / 1000.0,
        "us  p95=",
        Float64(samples[idx95]) / 1000.0,
        "us  p99=",
        Float64(samples[idx99]) / 1000.0,
        "us  max=",
        Float64(samples[n - 1]) / 1000.0,
        "us",
    )


def _print_throughput(
    label: StaticString, total_bytes: Int, elapsed_ns: UInt64
):
    var secs = Float64(elapsed_ns) / 1e9
    var mib_s = (Float64(total_bytes) / (1024.0 * 1024.0)) / secs
    var gbps = (Float64(total_bytes) * 8.0) / (secs * 1e9)
    print(
        label,
        " ",
        total_bytes // (1024 * 1024),
        "MiB in",
        secs,
        "s ->",
        mib_s,
        "MiB/s (",
        gbps,
        "Gbps)",
    )


def _make_acceptor() raises -> TlsAcceptor:
    var chain = server_chain_pem()
    return TlsAcceptor(
        TlsServerConfig(
            CertKeyPair.from_pem_bytes(
                chain.as_bytes(), SERVER_KEY_PEM.as_bytes()
            ),
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        )
    )


def _make_connector(*, with_cache: Bool) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(CA_CERT_PEM.as_bytes())
    var cache_cfg = SessionCacheConfig(
        max_entries=16 if with_cache else 0,
        ttl=Duration.secs(300),
        mode=SessionCacheMode.SHARD_LOCAL,
    )
    return TlsConnector(
        TlsClientConfig(
            root_store=Optional(roots^),
            session_cache=cache_cfg,
            tls_config=TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY),
        )
    )


# ===-----------------------------------------------------------------------===#
# Workload 1 & 2: Plain TcpStream Baseline
# ===-----------------------------------------------------------------------===#


def _bench_plain_tcp(mut io: FiberIo[DefaultProactor]) raises -> Bool:
    print("--- Plain TcpStream Baseline (loopback TCP) ---")
    var pl = TcpListener.bind(io, SockAddr.loopback(0))
    var addr = pl.local_addr()

    with pl^.closing(io) as l:
        var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
        with io.scope() as grp:

            def _srv(
                mut io2: FiberIo[DefaultProactor],
                var lptr: MutPointer[TcpListener, MutUntrackedOrigin],
            ) raises:
                var rbuf = List[UInt8](length=65536, fill=UInt8(0))
                # 1a & 1b: Bulk 16 KiB and 64 KiB
                for _ in range(2):
                    var sock = lptr[].accept(io2)
                    with sock^.closing(io2) as s:
                        var got = 0
                        while got < BULK_BYTES:
                            var n = s[].read(io2, Span(rbuf))
                            if n == 0:
                                break
                            got += n
                        var ack = Array[UInt8, 1](fill=UInt8(0xAA))
                        _ = s[].send_all(io2, Span(ack))

                # 2a & 2b: Ping-pong 64 B and 1024 B
                var ping_sizes: List[Int] = [64, 1024]
                for psz in ping_sizes:
                    var sock = lptr[].accept(io2)
                    with sock^.closing(io2) as s:
                        for _ in range(PING_WARMUP + PING_ITERS):
                            s[].recv_exact(io2, Span(rbuf)[0:psz])
                            _ = s[].send_all(io2, Span(rbuf)[0:psz])

            grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

            # Client bulk 16 KiB & 64 KiB
            var tx_buf = List[UInt8](length=65536, fill=UInt8(0x5A))
            var chunk_sizes: List[Int] = [16384, 65536]
            for csz in chunk_sizes:
                var cli = TcpStream.connect(io, addr)
                with cli^.closing(io) as c:
                    var t0 = UInt64(perf_counter_ns())
                    var sent = 0
                    while sent < BULK_BYTES:
                        var n = BULK_BYTES - sent
                        if n > csz:
                            n = csz
                        _ = c[].send_all(io, Span(tx_buf)[0:n])
                        sent += n
                    var ack = Array[UInt8, 1](fill=UInt8(0))
                    c[].recv_exact(io, Span(ack))
                    var t1 = UInt64(perf_counter_ns())
                    if csz == 16384:
                        _print_throughput(
                            "plain_tcp_bulk_16KiB", BULK_BYTES, t1 - t0
                        )
                    else:
                        _print_throughput(
                            "plain_tcp_bulk_64KiB", BULK_BYTES, t1 - t0
                        )

            # Client ping-pong 64 B & 1024 B
            var ping_sizes: List[Int] = [64, 1024]
            var ptx = Array[UInt8, 1024](fill=UInt8(0x3C))
            var prx = Array[UInt8, 1024](fill=UInt8(0))
            for psz in ping_sizes:
                var samples = List[UInt64](capacity=PING_ITERS)
                var cli = TcpStream.connect(io, addr)
                with cli^.closing(io) as c:
                    for i in range(PING_WARMUP + PING_ITERS):
                        var t0 = UInt64(perf_counter_ns())
                        _ = c[].send_all(io, Span(ptx)[0:psz])
                        c[].recv_exact(io, Span(prx)[0:psz])
                        var t1 = UInt64(perf_counter_ns())
                        if i >= PING_WARMUP:
                            samples.append(t1 - t0)
                if psz == 64:
                    _print_latency_stats("plain_tcp_ping_64B_rtt", samples)
                else:
                    _print_latency_stats("plain_tcp_ping_1024B_rtt", samples)
    return True


# ===-----------------------------------------------------------------------===#
# Workload 1, 2 & 3: perno-tls (TlsStream[TcpStream], BufChain, Resumption)
# ===-----------------------------------------------------------------------===#


def _bench_perno_tls(mut io: FiberIo[DefaultProactor]) raises -> Bool:
    print("\n--- perno-tls Benchmark (loopback TCP, TLS 1.3) ---")
    var acceptor = _make_acceptor()
    var conn_no_cache = _make_connector(with_cache=False)
    var conn_cached = _make_connector(with_cache=True)

    var tl = TlsListener.bind(io, SockAddr.loopback(0), acceptor.copy())
    var addr = tl.local_addr()

    with tl^.closing(io) as l:
        var lp = l._ptr.unsafe_origin_cast[MutUntrackedOrigin]()
        with io.scope() as grp:

            def _srv(
                mut io2: FiberIo[DefaultProactor],
                var lptr: MutPointer[TlsListener, MutUntrackedOrigin],
            ) raises:
                var rbuf = List[UInt8](length=65536, fill=UInt8(0))
                # 1. Bulk: 16 KiB, 64 KiB, and BufChain coalesced (16 KiB + 64 KiB)
                for _ in range(4):
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var got = 0
                        while got < BULK_BYTES:
                            var n = s.read(io2, Span(rbuf))
                            if n == 0:
                                break
                            got += n
                        var ack = Array[UInt8, 1](fill=UInt8(0xAA))
                        s.write_all(io2, Span(ack))

                # 2. Ping-pong: 64 B and 1024 B
                var ping_sizes: List[Int] = [64, 1024]
                for psz in ping_sizes:
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        for _ in range(PING_WARMUP + PING_ITERS):
                            read_exact(s[], io2, Span(rbuf)[0:psz])
                            s.write_all(io2, Span(rbuf)[0:psz])

                # 3a. Full TLS 1.3 handshakes
                for _ in range(HS_WARMUP + HS_ITERS):
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var b = Array[UInt8, 1](fill=UInt8(0x01))
                        s.write_all(io2, Span(b))

                # 3b. Resumed TLS 1.3 pairs (prime + resumed)
                for _ in range((HS_WARMUP + HS_ITERS) * 2):
                    var st = lptr[].accept(io2)
                    with st^.closing(io2) as s:
                        var b = Array[UInt8, 1](fill=UInt8(0x02))
                        s.write_all(io2, Span(b))
                        var r = Array[UInt8, 1](fill=UInt8(0))
                        _ = s.read(io2, Span(r))

            grp[].spawn(io, lp, _srv, usable_stack_bytes=262144)

            # 1a & 1b: Bulk write_all (16 KiB & 64 KiB)
            var tx_buf = List[UInt8](length=65536, fill=UInt8(0x5A))
            var chunk_sizes: List[Int] = [16384, 65536]
            for csz in chunk_sizes:
                var st = conn_no_cache.connect_addr(io, addr, "localhost")
                with st^.closing(io) as c:
                    var t0 = UInt64(perf_counter_ns())
                    var sent = 0
                    while sent < BULK_BYTES:
                        var n = BULK_BYTES - sent
                        if n > csz:
                            n = csz
                        c.write_all(io, Span(tx_buf)[0:n])
                        sent += n
                    var ack = Array[UInt8, 1](fill=UInt8(0))
                    read_exact(c[], io, Span(ack))
                    var t1 = UInt64(perf_counter_ns())
                    if csz == 16384:
                        _print_throughput(
                            "perno_tls_bulk_16KiB", BULK_BYTES, t1 - t0
                        )
                    else:
                        _print_throughput(
                            "perno_tls_bulk_64KiB", BULK_BYTES, t1 - t0
                        )

            # 1c & 1d: Bulk BufChain coalescing (4x4 KiB = 16 KiB, 4x16 KiB = 64 KiB)
            var raw4k = List[UInt8](length=4096, fill=UInt8(0x5B))
            var raw16k = List[UInt8](length=16384, fill=UInt8(0x5C))
            var seg4k = Bytes.copy_from(Span(raw4k))
            var seg16k = Bytes.copy_from(Span(raw16k))
            for mode in range(2):
                var st = conn_no_cache.connect_addr(io, addr, "localhost")
                with st^.closing(io) as c:
                    var t0 = UInt64(perf_counter_ns())
                    var sent = 0
                    while sent < BULK_BYTES:
                        var chain = BufChain()
                        for _ in range(4):
                            chain.push(
                                seg4k.copy() if mode == 0 else seg16k.copy()
                            )
                        sent += c.write_chain(io, chain)
                    var ack = Array[UInt8, 1](fill=UInt8(0))
                    read_exact(c[], io, Span(ack))
                    var t1 = UInt64(perf_counter_ns())
                    if mode == 0:
                        _print_throughput(
                            "perno_tls_bufchain_4x4KiB", BULK_BYTES, t1 - t0
                        )
                    else:
                        _print_throughput(
                            "perno_tls_bufchain_4x16KiB", BULK_BYTES, t1 - t0
                        )

            # 2a & 2b: Small-payload ping-pong RTT (64 B & 1024 B)
            var ping_sizes: List[Int] = [64, 1024]
            var ptx = Array[UInt8, 1024](fill=UInt8(0x3C))
            var prx = Array[UInt8, 1024](fill=UInt8(0))
            for psz in ping_sizes:
                var samples = List[UInt64](capacity=PING_ITERS)
                var st = conn_no_cache.connect_addr(io, addr, "localhost")
                with st^.closing(io) as c:
                    for i in range(PING_WARMUP + PING_ITERS):
                        var t0 = UInt64(perf_counter_ns())
                        c.write_all(io, Span(ptx)[0:psz])
                        read_exact(c[], io, Span(prx)[0:psz])
                        var t1 = UInt64(perf_counter_ns())
                        if i >= PING_WARMUP:
                            samples.append(t1 - t0)
                if psz == 64:
                    _print_latency_stats("perno_tls_ping_64B_rtt", samples)
                else:
                    _print_latency_stats("perno_tls_ping_1024B_rtt", samples)

            # 3a: Full TLS 1.3 handshake latency
            var hs_only_full = List[UInt64](capacity=HS_ITERS)
            var hs_tot_full = List[UInt64](capacity=HS_ITERS)
            for i in range(HS_WARMUP + HS_ITERS):
                var t_conn0 = UInt64(perf_counter_ns())
                var tcp = TcpStream.connect(io, addr)
                var t_hs0 = UInt64(perf_counter_ns())
                var st = conn_no_cache.connect(
                    io, tcp^, "localhost", addr.port()
                )
                var t_hs1 = UInt64(perf_counter_ns())
                with st^.closing(io) as c:
                    var info = c.connection_info()
                    if info.resumed:
                        raise Error("unexpected resumption on full hs bench")
                    var b = Array[UInt8, 1](fill=UInt8(0))
                    read_exact(c[], io, Span(b))
                if i >= HS_WARMUP:
                    hs_only_full.append(t_hs1 - t_hs0)
                    hs_tot_full.append(t_hs1 - t_conn0)
            _print_latency_stats("perno_tls_full_tls13_hs_only", hs_only_full)
            _print_latency_stats("perno_tls_full_tls13_tcp_hs", hs_tot_full)

            # 3b: Resumed TLS 1.3 session ticket handshake latency
            # Clear between pairs, prime with 1 full handshake, then measure 1 resumed handshake
            var hs_only_res = List[UInt64](capacity=HS_ITERS)
            var hs_tot_res = List[UInt64](capacity=HS_ITERS)
            for i in range(HS_WARMUP + HS_ITERS):
                conn_cached.clear_cache()
                var p_st = conn_cached.connect_addr(io, addr, "localhost")
                with p_st^.closing(io) as pc:
                    var pb = Array[UInt8, 1](fill=UInt8(0))
                    read_exact(pc[], io, Span(pb))
                    pc.write_all(io, Span(pb))

                var t_conn0 = UInt64(perf_counter_ns())
                var tcp = TcpStream.connect(io, addr)
                var t_hs0 = UInt64(perf_counter_ns())
                var st = conn_cached.connect(io, tcp^, "localhost", addr.port())
                var t_hs1 = UInt64(perf_counter_ns())
                with st^.closing(io) as c:
                    var info = c.connection_info()
                    if not info.resumed:
                        raise Error("expected resumed TLS 1.3 session")
                    var b = Array[UInt8, 1](fill=UInt8(0))
                    read_exact(c[], io, Span(b))
                    c.write_all(io, Span(b))
                if i >= HS_WARMUP:
                    hs_only_res.append(t_hs1 - t_hs0)
                    hs_tot_res.append(t_hs1 - t_conn0)
            _print_latency_stats("perno_tls_resumed_tls13_hs_only", hs_only_res)
            _print_latency_stats("perno_tls_resumed_tls13_tcp_hs", hs_tot_res)
    return True


def main() raises:
    _ = run(_bench_plain_tcp)
    _ = run(_bench_perno_tls)
