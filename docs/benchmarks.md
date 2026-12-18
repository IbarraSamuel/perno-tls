# Comparative Benchmarks (`-O3`, `alloc_spy == 0`)

`perno-tls` is benchmarked against both plain `perno` `TcpStream` (to measure TLS overhead) and a matched native C OpenSSL 3.x reference implementation across bulk throughput, small-payload ping-pong latency, and full vs. resumed TLS 1.3 handshakes.

> **Related Guides:** [README](../README.md) · [Architecture & I/O](architecture-and-io.md) · [Testing, DST & Sanitizers](testing-dst-and-sanitizers.md) · [Compatibility](compatibility.md)

---

## Methodology & Test Environment

- **Date:** `2026-12-18`
- **Hardware / OS:** macOS `osx-arm64` (Apple M1)
- **Toolchain:** Mojo `1.3.0 (421b1046)` at `-O3`, OpenSSL `3.6.5`
- **Protocol & Cipher:** Loopback TCP, **TLS 1.3 `TLS_AES_256_GCM_SHA384`**
- **Aggregation:** Median of 3 quiet-host interleaved runs
- **Workloads Compared:**
  - [`bench/bench_tls.mojo`](../bench/bench_tls.mojo) — `perno-tls` (`alloc_spy == 0` steady-state) and plain `perno` `TcpStream` at `-O3`, running cooperative client + server fibers on **1 core**.
  - [`bench/bench_openssl_c.c`](../bench/bench_openssl_c.c) — Native OpenSSL C at `-O3`, running across **2 OS threads** (client thread + `pthread` server).

> **Note on Core Count:** Because `bench_tls.mojo` drives both client encryption and server decryption cooperatively on a single core, `1549–1689 MiB/s` unidirectional throughput corresponds to `~3.0–3.3 GiB/s` aggregate encrypt + decrypt work on one core, whereas the 2-thread C reference spreads encryption and decryption across two cores.

---

## 1. Bulk Streaming Throughput (16 MiB)

| Workload / Chunk Size | Plain `TcpStream` *(1-core)* | `perno-tls` (`-O3`, *1-core*) | OpenSSL C (`-O3`, *2-thread*) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **16 KiB chunks** | `5716.33 MiB/s` | **`1549.04 MiB/s`** | `2754.82 MiB/s` | Zero-alloc `BioPair` ring I/O (`~3.0 GiB/s` aggregate encrypt+decrypt on 1 core) |
| **64 KiB chunks** | `7835.46 MiB/s` | **`1652.21 MiB/s`** | `2663.56 MiB/s` | Zero-alloc `BioPair` ring I/O (`BIO_nread0`/`BIO_nwrite0`) |
| **`BufChain` 4 × 4 KiB** | — | **`1541.57 MiB/s`** | — | Stack `iovec` coalescing into `wbio` |
| **`BufChain` 4 × 16 KiB** | — | **`1689.55 MiB/s`** | — | `+2.3%` over single-slice 64 KiB |

---

## 2. Small-Payload Ping-Pong Latency (`n = 1000`)

| Payload Size | Plain `TcpStream` (`p50` / `p99`) | `perno-tls` (`p50` / `p99`) | OpenSSL C (`-O3`, `p50` / `p99`) |
| :--- | :---: | :---: | :---: |
| **64 B** *(HTTP/2 frames / RPC)* | `19.0 µs` / `35.0 µs` | **`24.0 µs` / `47.0 µs`** | `24.0 µs` / `39.0 µs` |
| **1024 B** | `20.0 µs` / `30.0 µs` | **`26.0 µs` / `34.0 µs`** | `26.0 µs` / `37.0 µs` |

---

## 3. Handshake Latency (`n = 200`, Full TLS 1.3 vs. Resumed Ticket)

| Handshake Mode | `perno-tls` (`p50` / `p99`) | OpenSSL C (`-O3`, `p50` / `p99`) |
| :--- | :---: | :---: |
| **Full TLS 1.3** *(handshake-only)* | **`606.0 µs` / `754.0 µs`** | `607.0 µs` / `791.0 µs` |
| **Full TLS 1.3** *(TCP + handshake)* | **`652.0 µs` / `822.0 µs`** | `638.0 µs` / `852.0 µs` |
| **Resumed Session Ticket** *(handshake-only)* | **`398.0 µs` / `483.0 µs`** | `376.0 µs` / `420.0 µs` |
| **Resumed Session Ticket** *(TCP + handshake)* | **`460.0 µs` / `594.0 µs`** | `407.0 µs` / `461.0 µs` |

---

## Reproducing Locally

```bash
# Reproduce Mojo benchmarks (`plain TcpStream` + `perno-tls`)
pixi run bench-tls

# Reproduce OpenSSL C reference benchmarks (matched 16 MiB / n=1000 / n=200)
pixi run sh -c 'cc -O3 -I"$CONDA_PREFIX/include" -L"$CONDA_PREFIX/lib" -Wl,-rpath,"$CONDA_PREFIX/lib" bench/bench_openssl_c.c -lssl -lcrypto -pthread -o /tmp/bench_openssl_c && /tmp/bench_openssl_c --bulk-mb 16 --ping-iters 1000 --hs-iters 200 && rm -f /tmp/bench_openssl_c'
```
