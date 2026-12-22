"""Tier 3 Experimental (`perno_tls.experimental`) — Evolving Diagnostics & Runtime Previews.

Symbols in `perno_tls.experimental` may change signatures between minor `0.x`
releases while stabilizing for promotion into Tier 1 or Tier 2.
"""

from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import (
    CRYPTO_SONAME,
    SSL_SONAME,
    resolve_openssl_library_path,
)
from perno_tls.stats import TlsRuntimeStats, TlsStatsCollector


struct OpenSslVersionInfo(Copyable, Deinitable, Movable, Writable):
    """Runtime-probed OpenSSL 3.x shared library version and resolved paths."""

    var major: UInt32
    var backend_name: StaticString
    var crypto_path: String
    var ssl_path: String

    def __init__(
        out self,
        major: UInt32,
        backend_name: StaticString,
        var crypto_path: String,
        var ssl_path: String,
    ):
        self.major = major
        self.backend_name = backend_name
        self.crypto_path = crypto_path^
        self.ssl_path = ssl_path^

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "OpenSslVersionInfo(major=",
            self.major,
            ", backend=",
            self.backend_name,
            ", crypto=",
            self.crypto_path,
            ", ssl=",
            self.ssl_path,
            ")",
        )


def probe_openssl_version_info() raises TlsError -> OpenSslVersionInfo:
    """Probes the active OpenSSL 3.x shared library SONAME paths and major version.
    """
    var be = OpenSsl3Backend()
    return OpenSslVersionInfo(
        major=be.version_major(),
        backend_name=be.backend_name(),
        crypto_path=resolve_openssl_library_path(CRYPTO_SONAME),
        ssl_path=resolve_openssl_library_path(SSL_SONAME),
    )
