"""TLS configuration types, protocol/cipher policy defaults, and ALPN wire encoder."""

from std.ffi import c_long

from perno.core.duration import Duration
from perno.core.traits import Send
from perno_tls.certs import (
    CertKeyPair,
    OcspResponse,
    RootCertStore,
    SniEntry,
    StaticCertResolver,
)
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import TLS1_2_VERSION, TLS1_3_VERSION


comptime KeylogCallbackFn = def(StringSpan) thin -> None


__enum TlsVersion(Comparable, Equatable, TrivialRegisterPassable, Writable):
    """Supported TLS protocol versions."""

    case TLS_1_2
    case TLS_1_3

    @inline(.always)
    def wire_version(self) -> UInt16:
        match self:
            case .TLS_1_2:
                return UInt16(TLS1_2_VERSION)
            case .TLS_1_3:
                return UInt16(TLS1_3_VERSION)

    @inline(.always)
    def to_openssl_proto_version(self) -> c_long:
        return c_long(self.wire_version())

    @inline(.always)
    @staticmethod
    def from_wire_version(version: Int) -> Optional[Self]:
        if version == Int(TLS1_2_VERSION):
            return Self.TLS_1_2
        if version == Int(TLS1_3_VERSION):
            return Self.TLS_1_3
        return None

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self.wire_version() == other.wire_version()

    @inline(.always)
    def __lt__(self, other: Self) -> Bool:
        return self.wire_version() < other.wire_version()

    @inline(.always)
    def __le__(self, other: Self) -> Bool:
        return self.wire_version() <= other.wire_version()

    @inline(.always)
    def __gt__(self, other: Self) -> Bool:
        return self.wire_version() > other.wire_version()

    @inline(.always)
    def __ge__(self, other: Self) -> Bool:
        return self.wire_version() >= other.wire_version()

    def write_to(self, mut writer: Some[Writer]):
        match self:
            case .TLS_1_2:
                writer.write("TlsVersion.TLS_1_2")
            case .TLS_1_3:
                writer.write("TlsVersion.TLS_1_3")


__enum TlsProtocolPreset(Equatable, TrivialRegisterPassable, Writable):
    """Protocol version policy preset."""

    case DEFAULT
    case TLS_1_3_ONLY

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self._get_enum_discriminant() == other._get_enum_discriminant()

    def write_to(self, mut writer: Some[Writer]):
        match self:
            case .DEFAULT:
                writer.write("TlsProtocolPreset.DEFAULT")
            case .TLS_1_3_ONLY:
                writer.write("TlsProtocolPreset.TLS_1_3_ONLY")


__enum ClientAuthMode(Equatable, TrivialRegisterPassable, Writable):
    """Server-side mTLS client certificate verification policy."""

    case NONE
    case OPTIONAL
    case REQUIRED

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self._get_enum_discriminant() == other._get_enum_discriminant()

    def write_to(self, mut writer: Some[Writer]):
        match self:
            case .NONE:
                writer.write("ClientAuthMode.NONE")
            case .OPTIONAL:
                writer.write("ClientAuthMode.OPTIONAL")
            case .REQUIRED:
                writer.write("ClientAuthMode.REQUIRED")


__enum TlsVerifyMode(Equatable, TrivialRegisterPassable, Writable):
    """Client-side peer certificate verification policy."""

    case FULL
    case CA_ONLY_NO_HOSTNAME
    case INSECURE_SKIP_VERIFY

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self._get_enum_discriminant() == other._get_enum_discriminant()

    def write_to(self, mut writer: Some[Writer]):
        match self:
            case .FULL:
                writer.write("TlsVerifyMode.FULL")
            case .CA_ONLY_NO_HOSTNAME:
                writer.write("TlsVerifyMode.CA_ONLY_NO_HOSTNAME")
            case .INSECURE_SKIP_VERIFY:
                writer.write("TlsVerifyMode.INSECURE_SKIP_VERIFY")


__enum SessionCacheMode(Equatable, TrivialRegisterPassable, Writable):
    """Client session cache concurrency mode across runtime shards."""

    case SHARED
    case SHARD_LOCAL

    @inline(.always)
    def __eq__(self, other: Self) -> Bool:
        return self._get_enum_discriminant() == other._get_enum_discriminant()

    def write_to(self, mut writer: Some[Writer]):
        match self:
            case .SHARED:
                writer.write("SessionCacheMode.SHARED")
            case .SHARD_LOCAL:
                writer.write("SessionCacheMode.SHARD_LOCAL")


struct SessionCacheConfig(Movable, Send, TrivialRegisterPassable):
    """Configuration for the bounded LRU + TTL client `SSL_SESSION` cache."""

    var max_entries: Int
    var ttl: Duration
    var mode: SessionCacheMode

    def __init__(
        out self,
        *,
        max_entries: Int = 256,
        ttl: Duration = Duration.secs(300),
        mode: SessionCacheMode = SessionCacheMode.SHARED,
    ):
        self.max_entries = max_entries
        self.ttl = ttl
        self.mode = mode


def _clone_string_list(src: List[String]) -> List[String]:
    var out = List[String](capacity=len(src))
    for i in range(len(src)):
        out.append(src[i])
    return out^


def encode_alpn_wire(protocols: List[String]) raises TlsError -> List[UInt8]:
    """Encodes ALPN protocol identifiers into RFC 7301 length-prefixed wire format.
    """
    var wire = List[UInt8]()
    for i in range(len(protocols)):
        var b = protocols[i].as_bytes()
        var n = len(b)
        if n == 0 or n > 255:
            raise TlsError.INVALID_CONFIG
        wire.append(UInt8(n))
        for j in range(n):
            wire.append(b[j])
    return wire^


struct TlsConfig(Copyable, Deinitable, Movable, Send):
    """Shared TLS protocol, BIO, ALPN, shutdown, and keylog configuration."""

    comptime MIN_BIO_BUF_SIZE: Int = 18_432
    comptime DEFAULT_BIO_BUF_SIZE: Int = 32_768
    comptime DEFAULT_TLS12_CIPHERS: StaticString = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
    comptime DEFAULT_TLS13_CIPHERSUITES: StaticString = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"

    var preset: TlsProtocolPreset
    var min_version: Optional[TlsVersion]
    var max_version: Optional[TlsVersion]
    var alpn_protocols: List[String]
    var alpn_required: Bool
    var bio_buf_size: Int
    var release_buffers: Bool
    var ignore_unexpected_eof: Bool
    var wait_for_peer_close_notify: Bool
    var keylog_cb: Optional[KeylogCallbackFn]
    var tls12_cipher_list: String
    var tls13_ciphersuites: String

    def __init__(
        out self,
        *,
        preset: TlsProtocolPreset = TlsProtocolPreset.DEFAULT,
        min_version: Optional[TlsVersion] = None,
        max_version: Optional[TlsVersion] = None,
        var alpn_protocols: List[String] = List[String](),
        alpn_required: Bool = False,
        bio_buf_size: Int = Self.DEFAULT_BIO_BUF_SIZE,
        release_buffers: Bool = False,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        keylog_cb: Optional[KeylogCallbackFn] = None,
        var tls12_cipher_list: String = String(Self.DEFAULT_TLS12_CIPHERS),
        var tls13_ciphersuites: String = String(
            Self.DEFAULT_TLS13_CIPHERSUITES
        ),
    ):
        self.preset = preset
        self.min_version = min_version
        self.max_version = max_version
        self.alpn_protocols = alpn_protocols^
        self.alpn_required = alpn_required
        self.bio_buf_size = bio_buf_size
        self.release_buffers = release_buffers
        self.ignore_unexpected_eof = ignore_unexpected_eof
        self.wait_for_peer_close_notify = wait_for_peer_close_notify
        self.keylog_cb = keylog_cb
        self.tls12_cipher_list = tls12_cipher_list^
        self.tls13_ciphersuites = tls13_ciphersuites^

    def __init__(out self, *, copy: Self):
        self.preset = copy.preset
        self.min_version = copy.min_version
        self.max_version = copy.max_version
        self.alpn_protocols = _clone_string_list(copy.alpn_protocols)
        self.alpn_required = copy.alpn_required
        self.bio_buf_size = copy.bio_buf_size
        self.release_buffers = copy.release_buffers
        self.ignore_unexpected_eof = copy.ignore_unexpected_eof
        self.wait_for_peer_close_notify = copy.wait_for_peer_close_notify
        self.keylog_cb = copy.keylog_cb
        self.tls12_cipher_list = copy.tls12_cipher_list
        self.tls13_ciphersuites = copy.tls13_ciphersuites

    def resolved_versions(
        self,
    ) raises TlsError -> Tuple[TlsVersion, TlsVersion]:
        var min_v: TlsVersion
        var max_v: TlsVersion
        if self.preset == TlsProtocolPreset.TLS_1_3_ONLY:
            if case .some(mv) = self.min_version:
                if mv != TlsVersion.TLS_1_3:
                    raise TlsError.INVALID_CONFIG
            if case .some(xv) = self.max_version:
                if xv != TlsVersion.TLS_1_3:
                    raise TlsError.INVALID_CONFIG
            min_v = TlsVersion.TLS_1_3
            max_v = TlsVersion.TLS_1_3
        else:
            min_v = self.min_version.or_else(TlsVersion.TLS_1_2)
            max_v = self.max_version.or_else(TlsVersion.TLS_1_3)
            if min_v > max_v:
                raise TlsError.INVALID_CONFIG
        return (min_v, max_v)

    def validate(self) raises TlsError:
        if self.bio_buf_size < Self.MIN_BIO_BUF_SIZE:
            raise TlsError.INVALID_CONFIG
        _ = self.resolved_versions()
        _ = encode_alpn_wire(self.alpn_protocols)


struct TlsServerConfig(Copyable, Deinitable, Movable, Send):
    """Server TLS configuration (`CertKeyPair`, SNI entries, mTLS, OCSP, tickets).
    """

    var cert: CertKeyPair
    var sni_entries: List[SniEntry]
    var strict_sni: Bool
    var client_auth: ClientAuthMode
    var client_ca_store: Optional[RootCertStore]
    var ocsp_response: Optional[OcspResponse]
    var enable_tickets: Bool
    var ticket_timeout_secs: Int
    var tls_config: TlsConfig

    def __init__(
        out self,
        var cert: CertKeyPair,
        *,
        var sni_entries: List[SniEntry] = List[SniEntry](),
        strict_sni: Bool = False,
        client_auth: ClientAuthMode = ClientAuthMode.NONE,
        var client_ca_store: Optional[RootCertStore] = None,
        var ocsp_response: Optional[OcspResponse] = None,
        enable_tickets: Bool = True,
        ticket_timeout_secs: Int = 3600,
        var tls_config: TlsConfig = TlsConfig(),
    ):
        self.cert = cert^
        self.sni_entries = sni_entries^
        self.strict_sni = strict_sni
        self.client_auth = client_auth
        self.client_ca_store = client_ca_store^
        self.ocsp_response = ocsp_response^
        self.enable_tickets = enable_tickets
        self.ticket_timeout_secs = ticket_timeout_secs
        self.tls_config = tls_config^

    def __init__(out self, *, copy: Self):
        self.cert = copy.cert.copy()
        self.sni_entries = List[SniEntry](capacity=len(copy.sni_entries))
        for i in range(len(copy.sni_entries)):
            self.sni_entries.append(copy.sni_entries[i].copy())
        self.strict_sni = copy.strict_sni
        self.client_auth = copy.client_auth
        self.client_ca_store = copy.client_ca_store.copy()
        self.ocsp_response = copy.ocsp_response.copy()
        self.enable_tickets = copy.enable_tickets
        self.ticket_timeout_secs = copy.ticket_timeout_secs
        self.tls_config = copy.tls_config.copy()

    @staticmethod
    def from_resolver(
        resolver: StaticCertResolver,
        *,
        strict_sni: Bool = False,
        client_auth: ClientAuthMode = ClientAuthMode.NONE,
        var client_ca_store: Optional[RootCertStore] = None,
        var ocsp_response: Optional[OcspResponse] = None,
        enable_tickets: Bool = True,
        ticket_timeout_secs: Int = 3600,
        var tls_config: TlsConfig = TlsConfig(),
    ) -> Self:
        """Constructs a `TlsServerConfig` populated from a `StaticCertResolver`.
        """
        return Self(
            resolver.default_cert().copy(),
            sni_entries=resolver.to_sni_entries(),
            strict_sni=strict_sni,
            client_auth=client_auth,
            client_ca_store=client_ca_store^,
            ocsp_response=ocsp_response^,
            enable_tickets=enable_tickets,
            ticket_timeout_secs=ticket_timeout_secs,
            tls_config=tls_config^,
        )

    def validate(self) raises TlsError:
        self.tls_config.validate()
        if self.ticket_timeout_secs <= 0:
            raise TlsError.INVALID_CONFIG
        if self.client_auth != ClientAuthMode.NONE:
            if case .some(ref store) = self.client_ca_store:
                if store.len() <= 0:
                    raise TlsError.TRUST_STORE_EMPTY
            else:
                raise TlsError.TRUST_STORE_EMPTY


struct TlsClientConfig(Copyable, Deinitable, Movable, Send):
    """Client TLS configuration (verification policy, trust store, mTLS, session cache).
    """

    var verify_mode: TlsVerifyMode
    var root_store: Optional[RootCertStore]
    var client_cert: Optional[CertKeyPair]
    var sni_override: Optional[String]
    var disable_sni: Bool
    var session_cache: SessionCacheConfig
    var tls_config: TlsConfig

    def __init__(
        out self,
        *,
        verify_mode: TlsVerifyMode = TlsVerifyMode.FULL,
        var root_store: Optional[RootCertStore] = None,
        var client_cert: Optional[CertKeyPair] = None,
        var sni_override: Optional[String] = None,
        disable_sni: Bool = False,
        session_cache: SessionCacheConfig = SessionCacheConfig(),
        var tls_config: TlsConfig = TlsConfig(),
    ):
        self.verify_mode = verify_mode
        self.root_store = root_store^
        self.client_cert = client_cert^
        self.sni_override = sni_override^
        self.disable_sni = disable_sni
        self.session_cache = session_cache
        self.tls_config = tls_config^

    def __init__(out self, *, copy: Self):
        self.verify_mode = copy.verify_mode
        self.root_store = copy.root_store.copy()
        self.client_cert = copy.client_cert.copy()
        self.sni_override = copy.sni_override
        self.disable_sni = copy.disable_sni
        self.session_cache = copy.session_cache
        self.tls_config = copy.tls_config.copy()

    def validate(self) raises TlsError:
        self.tls_config.validate()
        if self.session_cache.max_entries < 0:
            raise TlsError.INVALID_CONFIG
        if case .some(ref store) = self.root_store:
            if store.len() <= 0:
                raise TlsError.TRUST_STORE_EMPTY
