# Contributing to Perno-TLS

Thank you for contributing to **Perno-TLS** (`perno_tls`). This guide covers local toolchain setup, verification gates, formatting, and architectural invariants enforced in CI.

> **Related Docs:** [README](README.md) · [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) · [Compatibility](docs/compatibility.md) · [DESIGN.md](DESIGN.md) · [SECURITY.md](SECURITY.md)

---

## Prerequisites

`perno-tls` requires **Mojo `==1.3.0`** managed via [`pixi`](https://pixi.sh) (automatically pulling `openssl >=3.0,<4`, `ca-certificates`, and pinned `perno` from `https://prefix.dev/max` and `https://prefix.dev/conda-forge`):

```bash
pixi install
```

On Linux, `clang` is required for building the `alloc_spy` shared library and sanitizer shims.

---

## Verification & Test Matrix

Run the full verification suite before opening a PR:

```bash
# Full unit, DST, OpenSSL interop, alloc_spy == 0, compile-fail, cross-compile, docs, prelude & .mojoc suite
pixi run test-all
```

Individual test, sanitizer, packaging, benchmark, and formatting tasks:

```bash
pixi run test                 # All unit, stream, split, MaybeTls, DST, interop, alloc_spy & lifecycle tests
pixi run test-prelude         # Enforce Tier-1 <= 45 exports & zero SPI leaks
pixi run test-dst             # Deterministic Simulation Testing (SimProactor)
pixi run test-interop         # Live OpenSSL 3.x CLI (s_client / s_server) interoperability
pixi run test-alloc-spy       # Strict alloc_spy == 0 steady-state I/O gate
pixi run test-compile-fail    # Linear Closing*, handle escape, Copyable & Tier-1 isolation guards
pixi run test-cross           # Cross-target LLVM/ASM IR verification
pixi run test-docs            # Compile README.md, docs/*.md fenced snippets & examples/*.mojo with --Werror
pixi run test-asan            # AddressSanitizer + UBSan (+ LSan leak detection on Linux)
pixi run test-tsan            # ThreadSanitizer multi-shard hot-reload & session cache stress
pixi run test-mojoc           # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build      # External pixi-build-mojo consumer workspace verification
pixi run build-package        # Precompile package/perno_tls.mojoc with --Werror
pixi run bench-tls            # Run comparative Mojo plain-TCP vs. perno-tls benchmarks (-O3)
pixi run format               # Format perno_tls, tests, examples & bench with mojo format
```

Under Linux Docker containers where seccomp blocks `io_uring_setup` (`EPERM`), set `PERNO_ALLOW_EPOLL_FALLBACK=1` to run the live-socket suites over `EpollProactor`. See [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) for sanitizer and DST details.

---

## Architectural & Code Style Invariants

1. **Zero warnings (`--Werror`) & formatting**: All packages, tests, docs snippets, and examples must compile cleanly under `--Werror` and produce a clean `git diff` after `pixi run format`.
2. **Tier-1 prelude budget (`<= 45` symbols)**: `perno_tls/__init__.mojo` must remain strictly curated (`pixi run test-prelude`) and never leak Tier-2 SPI types (`TlsSession`, `BioPair`, `OpenSsl3Backend`, `OpenSslLib`, etc.).
3. **Zero steady-state allocations (`alloc_spy == 0`)**: Steady-state reads/writes, `write_chain_with`, `probe_idle_healthy(io)`, and slab-backed `into_split(io)` / `reunite()` must pass `pixi run test-alloc-spy`.
4. **Public `perno` facades only**: `perno_tls/` modules must import strictly from `perno`, `perno.spi`, and `perno.bytes` (zero internal `perno.*` submodules or concrete-proactor bitcast ladders).
5. **Security & hygiene**: Never retain raw private key bytes after `EVP_PKEY` construction, always drain OpenSSL's error queue synchronously before any async yield (`LD-5`), and keep `perno-tls` strictly TLS-only with zero unexpected runtime dependencies.
6. **Commit style**: Keep commits focused and atomic, prefixed with `[perno-tls]` and signed off with `git commit -s`.
