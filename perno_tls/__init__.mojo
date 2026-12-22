"""Perno-TLS — Performance-first TLS 1.2/1.3 package for Mojo built on OpenSSL 3.x and Perno.

### Three-Tier API Stability
- **Tier 1 (`perno_tls`)**: Curated application prelude (`<= 45` symbols) —
  `TlsAcceptor`, `TlsConnector`, `TlsListener`, `TlsIncoming`, `TlsStream`,
  `MaybeTlsStream`, `Closing*` guards, `TlsReadHalf`/`TlsWriteHalf`,
  `CertKeyPair`, `RootCertStore`, `OcspResponse`, `SniEntry`, `TlsConfig`,
  `TlsServerConfig`, `TlsClientConfig`, `TicketKey`, `TlsConnectionInfo`, and
  `TlsError`/`TlsErrorContext`.
- **Tier 2 (`perno_tls.spi`)**: Systems Programming Interface (`TlsSession`,
  `BioPair`, `TlsIoStep`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`,
  `SessionCache`, `SniTableSnapshot`, `TicketKeyRing`, `TlsClockHook`).
- **Tier 3 (`perno_tls.experimental`)**: Evolving previews
  (`probe_openssl_version_info`, `TlsRuntimeStats`).
- **Internal (`perno_tls._compat`)**: Isolated Mojo 1.3.0 compatibility shims.
"""

from perno.spi import SplittableStream
from perno_tls._compat import PERNO_TLS_VERSION
from perno_tls.acceptor import TlsAcceptor, TlsReloadHandle
from perno_tls.certs import (
    CertKeyPair,
    CertResolver,
    OcspResponse,
    RootCertStore,
    SniEntry,
    StaticCertResolver,
)
from perno_tls.config import (
    ClientAuthMode,
    KeylogCallbackFn,
    SessionCacheConfig,
    SessionCacheMode,
    TlsClientConfig,
    TlsConfig,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
    TlsVersion,
)
from perno_tls.connector import TlsConnector
from perno_tls.error import TlsError, TlsErrorCode, TlsErrorContext
from perno_tls.listener import (
    ClosingTlsListener,
    TlsIncoming,
    TlsListener,
    TlsListenerHandle,
)
from perno_tls.maybe_tls import (
    ClosingMaybeTlsReadHalf,
    ClosingMaybeTlsStream,
    ClosingMaybeTlsWriteHalf,
    MaybeTlsReadHalf,
    MaybeTlsStream,
    MaybeTlsStreamHandle,
    MaybeTlsWriteHalf,
)
from perno_tls.session import TlsConnectionInfo
from perno_tls.stream import (
    ClosingTlsReadHalf,
    ClosingTlsStream,
    ClosingTlsWriteHalf,
    TlsReadHalf,
    TlsStream,
    TlsStreamHandle,
    TlsWriteHalf,
)
from perno_tls.tickets import TicketKey
