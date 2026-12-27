# Perno-TLS Examples

Runnable programs demonstrating TLS 1.2/1.3 servers, clients, hot reload, mTLS, OCSP, full-duplex splitting, and deterministic simulation.

## Running Examples

From the repository root:

```bash
pixi run mojo run --Werror -I . examples/<file>.mojo
```

## Example Catalog

| Example | Demonstrates |
| :--- | :--- |
| [`tls_echo.mojo`](tls_echo.mojo) | Async TLS 1.3 echo server & client (`TlsListener`, `TlsIncoming`, `ClosingTlsStream`) |
| [`tls_client_https.mojo`](tls_client_https.mojo) | `MaybeTlsStream` HTTPS client, `write_chain_with`, `probe_idle_healthy`, and resumption |
| [`tls_sni_hot_reload.mojo`](tls_sni_hot_reload.mojo) | Exact + wildcard SNI, wait-free shared `TlsAcceptor.reload()`, and ticket rotation |
| [`tls_mtls_and_ocsp.mojo`](tls_mtls_and_ocsp.mojo) | Mutual TLS (`ClientAuthMode.REQUIRED`), peer cert inspection, and OCSP stapling |
| [`tls_split_duplex.mojo`](tls_split_duplex.mojo) | Concurrent full-duplex `into_split(io)`, TLS 1.3 `KeyUpdate`, and `reunite()` |
| [`tls_dst_sim.mojo`](tls_dst_sim.mojo) | Hermetic `SimProactor` DST with virtual clock and zero-FD-leak checks |

## See Also

- [Perno-TLS README](../README.md) · [Getting Started](../docs/getting-started.md) · [Troubleshooting](../docs/troubleshooting.md) · [Agent Guide](../AGENTS.md)
