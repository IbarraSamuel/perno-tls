# Security Policy

## Supported Versions

Security fixes are maintained for the current minor release line on stable Mojo `1.3.0` and OpenSSL `>=3.0,<4`:

| Version | Supported | Runtime Requirements |
| :--- | :---: | :--- |
| `0.2.x` | Yes | Mojo `==1.3.0`, OpenSSL `>=3.0,<4`, `perno >=0.2.0,<0.3` |
| `< 0.2.0` | No | Upgrade to `0.2.x` |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report suspected vulnerabilities privately via GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting:** https://github.com/IbarraSamuel/perno-tls/security/advisories/new

Include as much of the following as possible so we can triage and reproduce quickly:

- Affected `perno-tls` version / commit SHA, Mojo version, OS/architecture, and OpenSSL 3.x version (`probe_openssl_version_info()`).
- Impact classification (e.g., certificate/hostname verification bypass, memory safety / UAF, key disclosure, truncation / downgrade, denial of service).
- Minimal reproducer (a `SimProactor` DST or loopback test case is ideal).

We aim to acknowledge reports within **72 hours** and coordinate a fix and disclosure timeline with the reporter before publishing details.

---

## Security Posture & Hardening Defaults

`perno-tls` is built with conservative defaults out of the box (detailed in [Security & Trust Store](docs/security-and-trust.md) and [Compatibility](docs/compatibility.md)):

- **Protocol & Cipher Policy:** TLS 1.2 + TLS 1.3 (TLS 1.3 preferred; `TLS_1_3_ONLY` preset available); TLS 1.2 restricted strictly to ECDHE + AEAD (`AES-GCM` / `CHACHA20-POLY1305`), never OpenSSL `DEFAULT`. Compression and renegotiation are always disabled.
- **Strict OpenSSL 3.x Loading:** Loads strictly versioned SONAMEs (`libssl.3.dylib` / `libssl.so.3`) and rejects Apple LibreSSL, OpenSSL 1.1.x, and OpenSSL 4.x at startup.
- **Peer Verification & Truncation Defense:** `TlsVerifyMode.FULL` (CA + strict DNS/IP SAN check, RFC 6066 IP-literal SNI suppression) and strict `TlsError.UNEXPECTED_EOF` on unclean transport EOF are enabled by default.
- **Key & Memory Hygiene:** Temporary key buffers are cleansed with `OPENSSL_cleanse` and dropped immediately after `EVP_PKEY` loading; `TicketKey` uses `perno.spi.secure_zero` and `perno.spi.constant_time_eq`; CI gates ASan, UBSan, LSan, TSan, and compile-time linear connection safety.
