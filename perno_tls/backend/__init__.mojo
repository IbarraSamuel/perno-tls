"""Internal TLS backend trait and OpenSSL 3.x implementation."""

from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.backend.`trait` import (
    BackendImmOpaque,
    BackendOpaque,
    BackendOpaqueOpt,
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
