# Security Policy, Certificate Loading & Trust Store

`perno-tls` enforces conservative, production-grade TLS defaults out of the box while keeping certificate parsing and trust-store resolution 100% in-memory and hermetic when needed for deterministic simulation testing (DST).

> **Related Guides:** [Getting Started](getting-started.md) · [Server Features & Reload](server-features-and-reload.md) · [Testing, DST & Sanitizers](testing-dst-and-sanitizers.md) · [Compatibility](../COMPATIBILITY.md)

---

## 1. Protocol Versions & Cipher Suites

By default (`TlsProtocolPreset.DEFAULT`), both **TLS 1.2** and **TLS 1.3** are enabled (TLS 1.3 preferred). You can require strict TLS 1.3 via `TlsProtocolPreset.TLS_1_3_ONLY` or specify explicit `min_version` / `max_version`:

- **TLS 1.2 cipher list**: Restricted exclusively to **ECDHE + AEAD** (`AES-GCM` and `CHACHA20-POLY1305`)—**never** OpenSSL's permissive `DEFAULT` string.
- **TLS 1.3 ciphersuites**: `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256`.
- **Disabled legacy features**: `SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION` is always applied to every `SSL_CTX`, plus `SSL_OP_CIPHER_SERVER_PREFERENCE` and `SSL_SESS_CACHE_OFF` on server contexts (disabling OpenSSL's redundant stateful server-side cache when stateless session tickets are used).
- **Strict SNI enforcement**: When `TlsServerConfig(strict_sni=True)` is set, `_sni_servername_cb` rejects **both** unrecognized hostnames **and** missing SNI extensions with a fatal `unrecognized_name` alert.

```mojo
from std.testing import assert_equal, assert_true

from perno_tls import (
    TlsConfig,
    TlsError,
    TlsProtocolPreset,
    TlsVersion,
)


def main() raises:
    var default_cfg = TlsConfig()
    default_cfg.validate()
    var v_def = default_cfg.resolved_versions()
    assert_equal(v_def[0], TlsVersion.TLS_1_2)
    assert_equal(v_def[1], TlsVersion.TLS_1_3)

    var strict_13 = TlsConfig(preset=TlsProtocolPreset.TLS_1_3_ONLY)
    strict_13.validate()
    var v_13 = strict_13.resolved_versions()
    assert_equal(v_13[0], TlsVersion.TLS_1_3)
    assert_equal(v_13[1], TlsVersion.TLS_1_3)

    # Invalid version ordering is rejected eagerly at validate()
    var bad = TlsConfig(
        min_version=Optional(TlsVersion.TLS_1_3),
        max_version=Optional(TlsVersion.TLS_1_2),
    )
    var threw = False
    try:
        bad.validate()
    except err:
        threw = err == TlsError.INVALID_CONFIG
    assert_true(threw)
```

---

## 2. Client Verification (`TlsVerifyMode`) & IP-Literal SNI Rules

`TlsClientConfig.verify_mode` defaults to `TlsVerifyMode.FULL`:

| `TlsVerifyMode` | `SSL_VERIFY_*` | Hostname / IP SAN Check | SNI Behavior |
| :--- | :--- | :--- | :--- |
| **`FULL`** *(Default)* | `SSL_VERIFY_PEER` | Enforced (`X509_VERIFY_PARAM_set1_host` / `set1_ip_asc` with `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`) | Sent for DNS names; **omitted for IPv4/IPv6 literals** (RFC 6066) |
| **`CA_ONLY_NO_HOSTNAME`** | `SSL_VERIFY_PEER` | Skipped (verifies CA chain & expiry only) | Sent for DNS names unless `disable_sni=True` |
| **`INSECURE_SKIP_VERIFY`** | `SSL_VERIFY_NONE` | Skipped (no certificate verification) | Sent for DNS names unless `disable_sni=True` |

When connecting to an IP literal (e.g., `"127.0.0.1"`, `"::1"`, or `"[::1]"`), `perno-tls` strips optional brackets, detects IPv4/IPv6 literals via `perno.SockAddr.is_ip_literal`, suppresses the TLS SNI extension (RFC 6066 prohibits IP addresses in SNI), and verifies the IP SAN via `X509_VERIFY_PARAM_set1_ip_asc`.

```mojo
from std.testing import assert_false, assert_true

from perno_tls.spi import normalize_hostname_or_ip


def main() raises:
    var dns = normalize_hostname_or_ip("api.example.com")
    assert_false(dns[1])  # not an IP literal

    var v4 = normalize_hostname_or_ip("127.0.0.1")
    assert_true(v4[1])

    var v6 = normalize_hostname_or_ip("[::1]")
    assert_true(v6[1])
    assert_true(v6[0] == "::1")
```

---

## 3. `CertKeyPair`: Full-Chain Memory Loading & Zero Key Retention

`CertKeyPair` parses PEM chains (leaf + intermediates via `BIO_new_mem_buf` + looping `PEM_read_bio_X509`) or DER chains (`d2i_X509`), loads the private key into an `EVP_PKEY*` bound to the active `OSSL_LIB_CTX` via OpenSSL 3.x `_ex` loaders (`PEM_read_bio_PrivateKey_ex` / `d2i_AutoPrivateKey_ex`, reusing the process-wide `OpenSsl3Backend.shared()` singleton by default), validates that the key matches the leaf certificate (`SSL_CTX_check_private_key`), and **immediately cleanses (`OPENSSL_cleanse`) and drops** temporary key byte buffers.

- `CertKeyPair.from_pem_bytes(cert_chain_pem, private_key_pem)`
- `CertKeyPair.from_pem_files(cert_path, key_path)`
- `CertKeyPair.from_der_bytes(cert_der_chain, private_key_der)`

No raw private-key bytes are ever retained on `CertKeyPair`, `TlsServerConfig`, `TlsAcceptor`, or formatted in `TlsErrorContext`. On completed connections, `TlsConnectionInfo` exposes RFC 4514 `peer_subject` and `peer_issuer` DNs (via `X509_NAME_print_ex`) along with `peer_cert_der` and the full deduplicated `peer_cert_chain_der`.

---

## 4. Trust Store: System Roots vs. Hermetic `RootCertStore`

- **Explicit `RootCertStore` (`root_store=Optional(store)`)**:
  - `store` must contain at least 1 anchor (empty stores fail cleanly with `TlsError.TRUST_STORE_EMPTY`).
  - Loads anchors directly via `X509_STORE_add_cert`.
  - **Strictly skips** `SSL_CTX_set_default_verify_paths()`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and all OS PEM bundle probes—ensuring 100% hermetic behavior for `SimProactor` DST.
- **System Trust Store (`root_store=None`, default)**:
  1. Loads `SSL_CERT_FILE` (via `SSL_CTX_load_verify_file`) and `SSL_CERT_DIR` (via `SSL_CTX_load_verify_dir` / PEM files) if set.
  2. Calls `SSL_CTX_set_default_verify_paths(ctx)`.
  3. Checks `OPENSSL_sk_num(X509_STORE_get0_objects(...))`. If 0 anchors are loaded, probes standard conda & OS PEM bundles (`$CONDA_PREFIX/ssl/cert.pem`, `$CONDA_PREFIX/ssl/cacert.pem`, `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem`, `/etc/openssl/cert.pem`).
  4. If still 0 anchors are found, raises `TlsError.TRUST_STORE_EMPTY`.

```mojo
from std.testing import assert_true

from perno_tls import RootCertStore, TlsClientConfig, TlsConnector, TlsError


def main() raises:
    # Empty explicit RootCertStore fails deterministically with TRUST_STORE_EMPTY
    var empty = RootCertStore.empty()
    var cfg = TlsClientConfig(root_store=Optional(empty^))
    var failed = False
    try:
        _ = TlsConnector(cfg^)
    except err:
        failed = err == TlsError.TRUST_STORE_EMPTY
    assert_true(failed)
```

---

## 5. Unclean EOF Policy & Opt-In Keylog

- **Truncation defense**: If a peer closes the underlying TCP stream without sending a TLS `close_notify` alert, `TlsSession` and `TlsStream` raise `TlsError.UNEXPECTED_EOF` (`IoError.CONNABORTED` on `AsyncRead`) by default. Set `TlsConfig(ignore_unexpected_eof=True)` (`SSL_OP_IGNORE_UNEXPECTED_EOF`) only when interoperating with legacy non-compliant servers.
- **Keylog callback**: Set `TlsConfig(keylog_cb=Optional(my_cb))` (where `KeylogCallbackFn = def(StringSpan) thin -> None`) to emit `SSLKEYLOGFILE`-format lines synchronously for packet inspection during debugging.
