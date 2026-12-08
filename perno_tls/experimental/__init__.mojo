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


struct TlsRuntimeStats(Copyable, Defaultable, Movable, Writable):
    """Opt-in TLS diagnostic counters (zero global overhead on the hot path)."""

    var handshakes_completed: UInt64
    var handshakes_resumed: UInt64
    var handshakes_failed: UInt64
    var bytes_encrypted: UInt64
    var bytes_decrypted: UInt64
    var active_sessions: UInt64

    @inline(.always)
    def __init__(out self):
        self.handshakes_completed = 0
        self.handshakes_resumed = 0
        self.handshakes_failed = 0
        self.bytes_encrypted = 0
        self.bytes_decrypted = 0
        self.active_sessions = 0

    @inline(.always)
    def reset(mut self):
        self.handshakes_completed = 0
        self.handshakes_resumed = 0
        self.handshakes_failed = 0
        self.bytes_encrypted = 0
        self.bytes_decrypted = 0
        self.active_sessions = 0

    @inline(.always)
    def record_handshake(mut self, resumed: Bool):
        self.handshakes_completed += 1
        if resumed:
            self.handshakes_resumed += 1
        self.active_sessions += 1

    @inline(.always)
    def record_handshake_failure(mut self):
        self.handshakes_failed += 1

    @inline(.always)
    def record_session_closed(mut self):
        if self.active_sessions > 0:
            self.active_sessions -= 1

    @inline(.always)
    def record_encrypted(mut self, n: Int):
        if n > 0:
            self.bytes_encrypted += UInt64(n)

    @inline(.always)
    def record_decrypted(mut self, n: Int):
        if n > 0:
            self.bytes_decrypted += UInt64(n)

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "TlsRuntimeStats(handshakes=",
            self.handshakes_completed,
            ", resumed=",
            self.handshakes_resumed,
            ", failed=",
            self.handshakes_failed,
            ", enc_bytes=",
            self.bytes_encrypted,
            ", dec_bytes=",
            self.bytes_decrypted,
            ", active=",
            self.active_sessions,
            ")",
        )
