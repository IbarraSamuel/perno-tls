"""In-memory and file certificate/key loaders, trust store, OCSP staple bytes, and SNI resolver."""

from std.ffi import c_int, c_long, c_size_t
from std.memory import MutPointer, Pointer

from perno.spi import Send, Sync
from perno_tls.backend.`trait` import EvpPkeyHandle, X509Handle
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import (
    OPENSSL_C_INT_MAX,
    ImmBytePtr,
    ImmOpaque,
    Opaque,
    OpaqueOpt,
    OpenSslLib,
)


def _read_file_bytes(path: StringSpan) raises TlsError -> List[UInt8]:
    try:
        var f = open(String(path), "r")
        var data = f.read_bytes()
        f^.close()
        return data^
    except:
        raise TlsError.INVALID_PEM


def _cleanse_byte_list(ref lib: OpenSslLib, mut buf: List[UInt8]):
    var n = len(buf)
    if n > 0:
        var ptr = (
            buf.unsafe_ptr()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUntrackedOrigin]()
        )
        lib.openssl_cleanse(ptr, c_size_t(n))


def _parse_pem_x509_chain(
    ref lib: OpenSslLib, pem: Span[UInt8, _]
) raises TlsError -> List[X509Handle]:
    if len(pem) == 0 or len(pem) > OPENSSL_C_INT_MAX:
        raise TlsError.INVALID_PEM
    var raw_ptr = (
        pem.unsafe_ptr()
        .as_imm()
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[ImmUntrackedOrigin]()
    )
    guard case .some(bio) = lib.bio_new_mem_buf(raw_ptr, c_int(len(pem))) else:
        _ = lib.drain_errors()
        raise TlsError.INVALID_PEM

    var chain = List[X509Handle]()
    while True:
        var cert_opt = lib.pem_read_bio_x509(bio, None, None, None)
        if case .some(cert) = cert_opt:
            chain.append(cert)
        else:
            break

    # PEM_read_bio_X509 pushes PEM_R_NO_START_LINE on clean EOF after reading all certs.
    _ = lib.drain_errors()
    _ = lib.bio_free(bio)

    if len(chain) == 0:
        raise TlsError.INVALID_PEM
    for i in range(len(chain)):
        lib.prewarm_x509(chain[i])
    return chain^


def _free_x509_list(ref lib: OpenSslLib, mut certs: List[X509Handle]):
    for i in range(len(certs)):
        lib.x509_free(certs[i])
    certs.clear()


def _validate_cert_key_match(
    ref lib: OpenSslLib, leaf: X509Handle, pkey: EvpPkeyHandle
) raises TlsError:
    guard case .some(meth) = lib.tls_server_method() else:
        _ = lib.drain_errors()
        raise TlsError.BACKEND_UNAVAILABLE
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        _ = lib.drain_errors()
        raise TlsError.OPENSSL_ERROR

    if lib.ssl_ctx_use_certificate(ctx, leaf) != 1:
        _ = lib.drain_errors()
        lib.ssl_ctx_free(ctx)
        raise TlsError.INVALID_PEM
    if lib.ssl_ctx_use_private_key(ctx, pkey) != 1:
        _ = lib.drain_errors()
        lib.ssl_ctx_free(ctx)
        raise TlsError.KEY_MISMATCH
    if lib.ssl_ctx_check_private_key(ctx) != 1:
        _ = lib.drain_errors()
        lib.ssl_ctx_free(ctx)
        raise TlsError.KEY_MISMATCH

    _ = lib.drain_errors()
    lib.ssl_ctx_free(ctx)


def _resolve_backend(
    backend: Optional[OpenSsl3Backend],
) raises TlsError -> OpenSsl3Backend:
    if case .some(ref be) = backend:
        return be.copy()
    return OpenSsl3Backend.shared()


struct CertKeyPair(Copyable, Deinitable, Movable, Send, Sync):
    """Refcounted X.509 certificate chain (leaf + intermediates) and `EVP_PKEY`.

    Retains zero raw private-key bytes after construction (`EVP_PKEY*` only).
    """

    var _backend: OpenSsl3Backend
    var _chain: List[X509Handle]
    var _pkey: EvpPkeyHandle

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        var chain: List[X509Handle],
        pkey: EvpPkeyHandle,
    ):
        self._backend = backend^
        self._chain = chain^
        self._pkey = pkey

    def __init__(out self, *, copy: Self):
        self._backend = copy._backend.copy()
        ref lib = self._backend.lib()
        self._chain = List[X509Handle](capacity=len(copy._chain))
        for i in range(len(copy._chain)):
            var cert = copy._chain[i]
            _ = lib.x509_up_ref(cert)
            self._chain.append(cert)
        _ = lib.evp_pkey_up_ref(copy._pkey)
        self._pkey = copy._pkey

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        lib.evp_pkey_free(self._pkey)
        for i in range(len(self._chain)):
            lib.x509_free(self._chain[i])

    @staticmethod
    def from_pem_bytes(
        cert_chain_pem: Span[UInt8, _],
        private_key_pem: Span[UInt8, _],
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError -> Self:
        """Parses a PEM certificate chain (leaf first) and PEM private key purely in memory.
        """
        if (
            len(cert_chain_pem) == 0
            or len(private_key_pem) == 0
            or len(private_key_pem) > OPENSSL_C_INT_MAX
        ):
            raise TlsError.INVALID_PEM

        var be = _resolve_backend(backend)
        ref lib = be.lib()
        var lctx = lib.libctx()

        var chain = _parse_pem_x509_chain(lib, cert_chain_pem)

        var key_raw = (
            private_key_pem.unsafe_ptr()
            .as_imm()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[ImmUntrackedOrigin]()
        )
        var key_bio_opt = lib.bio_new_mem_buf(
            key_raw, c_int(len(private_key_pem))
        )
        guard case .some(key_bio) = key_bio_opt else:
            _ = lib.drain_errors()
            _free_x509_list(lib, chain)
            raise TlsError.INVALID_PEM

        var pkey_opt = lib.pem_read_bio_private_key_ex(
            key_bio, None, None, None, lctx, None
        )
        _ = lib.drain_errors()
        _ = lib.bio_free(key_bio)
        guard case .some(pkey) = pkey_opt else:
            _free_x509_list(lib, chain)
            raise TlsError.INVALID_PEM

        try:
            _validate_cert_key_match(lib, chain[0], pkey)
        except err:
            lib.evp_pkey_free(pkey)
            _free_x509_list(lib, chain)
            raise err

        return Self(be^, chain^, pkey)

    @staticmethod
    def from_pem_files(
        cert_path: StringSpan,
        key_path: StringSpan,
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError -> Self:
        """Loads PEM certificate chain and private key from files, cleansing temporary key bytes.
        """
        var be = _resolve_backend(backend)
        ref lib = be.lib()

        var cert_bytes = _read_file_bytes(cert_path)
        var key_bytes = _read_file_bytes(key_path)
        try:
            var pair = Self.from_pem_bytes(
                Span(cert_bytes), Span(key_bytes), Optional(be.copy())
            )
            _cleanse_byte_list(lib, key_bytes)
            return pair^
        except err:
            _cleanse_byte_list(lib, key_bytes)
            raise err

    @staticmethod
    def from_der_bytes(
        cert_der_chain: List[List[UInt8]],
        private_key_der: Span[UInt8, _],
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError -> Self:
        """Parses a DER certificate chain (leaf first) and DER private key purely in memory.
        """
        if len(cert_der_chain) == 0 or len(private_key_der) == 0:
            raise TlsError.INVALID_PEM

        var be = _resolve_backend(backend)
        ref lib = be.lib()
        var lctx = lib.libctx()

        var chain = List[X509Handle](capacity=len(cert_der_chain))
        for i in range(len(cert_der_chain)):
            var der_len = len(cert_der_chain[i])
            if der_len == 0:
                _free_x509_list(lib, chain)
                raise TlsError.INVALID_PEM
            var p: ImmBytePtr = (
                cert_der_chain[i]
                .unsafe_ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUntrackedOrigin]()
            )
            var pp = Pointer(to=p).unsafe_origin_cast[MutUntrackedOrigin]()
            var cert_opt = lib.d2i_x509(None, pp, c_long(der_len))
            _ = p
            _ = lib.drain_errors()
            guard case .some(cert) = cert_opt else:
                _free_x509_list(lib, chain)
                raise TlsError.INVALID_PEM
            lib.prewarm_x509(cert)
            chain.append(cert)

        var kp: ImmBytePtr = (
            private_key_der.unsafe_ptr()
            .as_imm()
            .unsafe_origin_cast[ImmUntrackedOrigin]()
        )
        var kpp = Pointer(to=kp).unsafe_origin_cast[MutUntrackedOrigin]()
        var pkey_opt = lib.d2i_auto_private_key_ex(
            None, kpp, c_long(len(private_key_der)), lctx, None
        )
        _ = kp
        _ = lib.drain_errors()
        guard case .some(pkey) = pkey_opt else:
            _free_x509_list(lib, chain)
            raise TlsError.INVALID_PEM

        try:
            _validate_cert_key_match(lib, chain[0], pkey)
        except err:
            lib.evp_pkey_free(pkey)
            _free_x509_list(lib, chain)
            raise err

        return Self(be^, chain^, pkey)

    @inline(.always)
    def chain_len(self) -> Int:
        return len(self._chain)

    @inline(.always)
    def leaf_handle(self) -> X509Handle:
        return self._chain[0]

    @inline(.always)
    def extra_chain_handle(self, idx: Int) -> X509Handle:
        return self._chain[idx]

    @inline(.always)
    def pkey_handle(self) -> EvpPkeyHandle:
        return self._pkey

    @inline(.always)
    def backend(self) -> OpenSsl3Backend:
        return self._backend.copy()


struct RootCertStore(Copyable, Deinitable, Movable, Send, Sync):
    """Explicit in-memory/file X.509 trust anchor store (skips OS probes when supplied).
    """

    var _backend: OpenSsl3Backend
    var _certs: List[X509Handle]

    def __init__(out self, var backend: OpenSsl3Backend):
        self._backend = backend^
        self._certs = List[X509Handle]()

    def __init__(out self, *, copy: Self):
        self._backend = copy._backend.copy()
        ref lib = self._backend.lib()
        self._certs = List[X509Handle](capacity=len(copy._certs))
        for i in range(len(copy._certs)):
            var c = copy._certs[i]
            _ = lib.x509_up_ref(c)
            self._certs.append(c)

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        for i in range(len(self._certs)):
            lib.x509_free(self._certs[i])

    @staticmethod
    def empty(
        backend: Optional[OpenSsl3Backend] = None,
    ) raises TlsError -> Self:
        return Self(_resolve_backend(backend))

    def add_pem_bytes(mut self, pem: Span[UInt8, _]) raises TlsError -> Int:
        ref lib = self._backend.lib()
        var parsed = _parse_pem_x509_chain(lib, pem)
        var added = len(parsed)
        for i in range(added):
            self._certs.append(parsed[i])
        return added

    def add_pem_file(mut self, path: StringSpan) raises TlsError -> Int:
        var pem_bytes = _read_file_bytes(path)
        return self.add_pem_bytes(Span(pem_bytes))

    def add_der_bytes(mut self, der: Span[UInt8, _]) raises TlsError:
        if len(der) == 0:
            raise TlsError.INVALID_PEM
        ref lib = self._backend.lib()
        var p: ImmBytePtr = (
            der.unsafe_ptr().as_imm().unsafe_origin_cast[ImmUntrackedOrigin]()
        )
        var pp = Pointer(to=p).unsafe_origin_cast[MutUntrackedOrigin]()
        var cert_opt = lib.d2i_x509(None, pp, c_long(len(der)))
        _ = p
        _ = lib.drain_errors()
        guard case .some(cert) = cert_opt else:
            raise TlsError.INVALID_PEM
        lib.prewarm_x509(cert)
        self._certs.append(cert)

    @inline(.always)
    def len(self) -> Int:
        return len(self._certs)

    @inline(.always)
    def __len__(self) -> Int:
        return len(self._certs)

    @inline(.always)
    def is_empty(self) -> Bool:
        return len(self._certs) == 0

    @inline(.always)
    def cert_handle(self, idx: Int) -> X509Handle:
        return self._certs[idx]

    @inline(.always)
    def backend(self) -> OpenSsl3Backend:
        return self._backend.copy()


struct OcspResponse(Copyable, Defaultable, Deinitable, Movable, Send, Sync):
    """Caller-supplied immutable DER-encoded OCSP staple response bytes (server-only).
    """

    var _der: List[UInt8]

    def __init__(out self):
        self._der = List[UInt8]()

    def __init__(out self, var der: List[UInt8]):
        self._der = der^

    @staticmethod
    def from_der_bytes(der: Span[UInt8, _]) raises TlsError -> Self:
        if len(der) == 0:
            raise TlsError.INVALID_PEM
        var out = List[UInt8](capacity=len(der))
        for i in range(len(der)):
            out.append(der[i])
        return Self(out^)

    @inline(.always)
    def as_bytes(ref self) -> type_of(Span(self._der)):
        return Span(self._der)

    @inline(.always)
    def len(self) -> Int:
        return len(self._der)

    @inline(.always)
    def is_empty(self) -> Bool:
        return len(self._der) == 0


struct SniEntry(Copyable, Deinitable, Movable, Send):
    """SNI certificate entry for exact (`api.example.com`) or single-label wildcard (`*.example.com`).
    """

    var server_name: String
    var cert: CertKeyPair
    var alpn_protocols: Optional[List[String]]
    var ocsp_response: Optional[OcspResponse]
    var alpn_required: Optional[Bool]

    def __init__(
        out self,
        server_name: StringSpan,
        var cert: CertKeyPair,
        var alpn_protocols: Optional[List[String]] = None,
        var ocsp_response: Optional[OcspResponse] = None,
        alpn_required: Optional[Bool] = None,
    ):
        self.server_name = normalize_sni_name(server_name)
        self.cert = cert^
        self.alpn_protocols = alpn_protocols^
        self.ocsp_response = ocsp_response^
        self.alpn_required = alpn_required

    def __init__(out self, *, copy: Self):
        self.server_name = copy.server_name
        self.cert = copy.cert.copy()
        if case .some(ref alpn) = copy.alpn_protocols:
            var cloned = List[String](capacity=len(alpn))
            for i in range(len(alpn)):
                cloned.append(alpn[i])
            self.alpn_protocols = Optional(cloned^)
        else:
            self.alpn_protocols = None
        self.ocsp_response = copy.ocsp_response.copy()
        self.alpn_required = copy.alpn_required


def normalize_sni_name(name: StringSpan) -> String:
    """Normalizes a DNS / SNI hostname to ASCII lowercase."""
    var bytes = name.as_bytes()
    var out = List[UInt8](capacity=len(bytes))
    for i in range(len(bytes)):
        var b = bytes[i]
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            out.append(b + UInt8(32))
        else:
            out.append(b)
    return String(StringSpan(unsafe_from_utf8=Span(out)))


def is_wildcard_sni_pattern(pattern_lower: StringSpan) -> Bool:
    """Returns `True` if `pattern_lower` is a valid single-label `*.domain` wildcard.
    """
    var b = pattern_lower.as_bytes()
    if len(b) < 3:
        return False
    if b[0] != UInt8(ord("*")) or b[1] != UInt8(ord(".")):
        return False
    # Reject trailing/empty suffix or additional wildcards
    if b[2] == UInt8(ord(".")):
        return False
    for i in range(2, len(b)):
        if b[i] == UInt8(ord("*")):
            return False
    return True


def wildcard_suffix_from_pattern(pattern_lower: StringSpan) -> String:
    """Extracts `.domain` suffix from `*.domain`."""
    var b = pattern_lower.as_bytes()
    var out = List[UInt8](capacity=len(b) - 1)
    for i in range(1, len(b)):
        out.append(b[i])
    return String(StringSpan(unsafe_from_utf8=Span(out)))


@inline(.always)
def ascii_lower_eq(a: Span[UInt8, _], b_lower: Span[UInt8, _]) -> Bool:
    """Zero-allocation ASCII case-insensitive equality against an already lowercased span.
    """
    if len(a) != len(b_lower):
        return False
    for i in range(len(a)):
        var ch = a[i]
        if ch >= UInt8(ord("A")) and ch <= UInt8(ord("Z")):
            ch += UInt8(32)
        if ch != b_lower[i]:
            return False
    return True


@inline(.always)
def match_wildcard_sni_bytes(
    sni: Span[UInt8, _], wildcard_suffix_lower: Span[UInt8, _]
) -> Bool:
    """Zero-allocation single-label `*.domain` match against `.domain` suffix.
    """
    var s_len = len(sni)
    var suf_len = len(wildcard_suffix_lower)
    if s_len <= suf_len or suf_len < 2:
        return False
    var prefix_len = s_len - suf_len
    for i in range(prefix_len):
        if sni[i] == UInt8(ord(".")):
            return False
    for j in range(suf_len):
        var ch = sni[prefix_len + j]
        if ch >= UInt8(ord("A")) and ch <= UInt8(ord("Z")):
            ch += UInt8(32)
        if ch != wildcard_suffix_lower[j]:
            return False
    return True


trait CertResolver(Copyable, Movable, Send):
    """Abstraction for SNI certificate selection."""

    def resolve_index(self, server_name: StringSpan) -> Optional[Int]:
        ...


struct StaticCertResolver(CertResolver, Deinitable):
    """Declarative exact + single-label wildcard SNI certificate resolver."""

    var _default_cert: CertKeyPair
    var _exact_names: List[String]
    var _exact_certs: List[CertKeyPair]
    var _wildcard_suffixes: List[String]
    var _wildcard_certs: List[CertKeyPair]

    def __init__(out self, var default_cert: CertKeyPair):
        self._default_cert = default_cert^
        self._exact_names = List[String]()
        self._exact_certs = List[CertKeyPair]()
        self._wildcard_suffixes = List[String]()
        self._wildcard_certs = List[CertKeyPair]()

    def __init__(out self, *, copy: Self):
        self._default_cert = copy._default_cert.copy()
        self._exact_names = List[String](capacity=len(copy._exact_names))
        for i in range(len(copy._exact_names)):
            self._exact_names.append(copy._exact_names[i])
        self._exact_certs = List[CertKeyPair](capacity=len(copy._exact_certs))
        for i in range(len(copy._exact_certs)):
            self._exact_certs.append(copy._exact_certs[i].copy())
        self._wildcard_suffixes = List[String](
            capacity=len(copy._wildcard_suffixes)
        )
        for i in range(len(copy._wildcard_suffixes)):
            self._wildcard_suffixes.append(copy._wildcard_suffixes[i])
        self._wildcard_certs = List[CertKeyPair](
            capacity=len(copy._wildcard_certs)
        )
        for i in range(len(copy._wildcard_certs)):
            self._wildcard_certs.append(copy._wildcard_certs[i].copy())

    def add_entry(
        mut self, server_name: StringSpan, var cert: CertKeyPair
    ) raises TlsError:
        var norm = normalize_sni_name(server_name)
        if norm.byte_length() == 0:
            raise TlsError.INVALID_CONFIG
        if "*" in norm:
            if not is_wildcard_sni_pattern(norm):
                raise TlsError.INVALID_CONFIG
            self._wildcard_suffixes.append(wildcard_suffix_from_pattern(norm))
            self._wildcard_certs.append(cert^)
        else:
            self._exact_names.append(norm^)
            self._exact_certs.append(cert^)

    def resolve_index(self, server_name: StringSpan) -> Optional[Int]:
        var sni_bytes = server_name.as_bytes()
        for i in range(len(self._exact_names)):
            if ascii_lower_eq(sni_bytes, self._exact_names[i].as_bytes()):
                return i
        for i in range(len(self._wildcard_suffixes)):
            if match_wildcard_sni_bytes(
                sni_bytes, self._wildcard_suffixes[i].as_bytes()
            ):
                return len(self._exact_names) + i
        return None

    def resolve(self, server_name: StringSpan) -> ref[self] CertKeyPair:
        var sni_bytes = server_name.as_bytes()
        for i in range(len(self._exact_names)):
            if ascii_lower_eq(sni_bytes, self._exact_names[i].as_bytes()):
                return (
                    Pointer(to=self._exact_certs[i])
                    .as_imm()
                    .unsafe_origin_cast[origin_of(self)]()[]
                )
        for i in range(len(self._wildcard_suffixes)):
            if match_wildcard_sni_bytes(
                sni_bytes, self._wildcard_suffixes[i].as_bytes()
            ):
                return (
                    Pointer(to=self._wildcard_certs[i])
                    .as_imm()
                    .unsafe_origin_cast[origin_of(self)]()[]
                )
        return self._default_cert

    @inline(.always)
    def default_cert(self) -> ref[self] CertKeyPair:
        return self._default_cert

    def to_sni_entries(self) -> List[SniEntry]:
        """Materializes exact and wildcard `SniEntry` values for `TlsServerConfig`.
        """
        var total = len(self._exact_names) + len(self._wildcard_suffixes)
        var out = List[SniEntry](capacity=total)
        for i in range(len(self._exact_names)):
            out.append(
                SniEntry(self._exact_names[i], self._exact_certs[i].copy())
            )
        for i in range(len(self._wildcard_suffixes)):
            out.append(
                SniEntry(
                    String("*", self._wildcard_suffixes[i]),
                    self._wildcard_certs[i].copy(),
                )
            )
        return out^
