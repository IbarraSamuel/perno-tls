"""Tier 2 SPI (`perno_tls.spi`) — Sans-I/O `TlsSession`, `TlsBackend`, `BioPair`, and internals."""

from perno_tls.acceptor import TlsReloadHandle
from perno_tls.backend.`trait` import (
    BioHandle,
    EvpPkeyHandle,
    SslCtxHandle,
    SslHandle,
    SslSessionHandle,
    TlsBackend,
    X509Handle,
    X509StoreHandle,
    X509VerifyParamHandle,
)
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.context import (
    AcceptorSnapshotGuard,
    ClientSslCtxOwner,
    ClientSslExData,
    ServerSnapshotController,
    SniTableSnapshot,
    SslCtxExData,
    configure_peer_verification,
    normalize_hostname_or_ip,
)
from perno_tls.error import (
    TlsLastError,
    drain_openssl_error_queue,
    format_openssl_error_string,
    map_x509_verify_error,
)
from perno_tls.ffi.openssl3 import OpenSslLib
from perno_tls.maybe_tls import MaybeTlsReadHalfHandle, MaybeTlsWriteHalfHandle
from perno_tls.session import (
    BioPair,
    ClientSslCtxGuard,
    TlsClockHook,
    TlsConnectionInfo,
    TlsIoStep,
    TlsSession,
)
from perno_tls.session_cache import (
    SessionCache,
    SessionCacheState,
    format_alpn_csv,
    make_session_cache_key,
)
from perno_tls.stats import TlsStatsCollector
from perno_tls.stream import (
    AsyncReadWith,
    AsyncWriteWith,
    TlsReadHalfHandle,
    TlsWriteHalfHandle,
)
from perno_tls.tickets import TicketKey, TicketKeyRing, TicketKeySnapshot
