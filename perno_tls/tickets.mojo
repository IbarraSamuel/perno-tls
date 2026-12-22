"""Stateless TLS session ticket keys (`TicketKey`, `TicketKeyRing`) and OpenSSL EVP ticket callback."""

from std.collections import Array
from std.ffi import c_int, c_size_t, c_uint
from std.memory import Pointer, unsafe_memcpy

from perno.spi import Send, Sync, constant_time_eq, secure_zero
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import (
    OSSL_PARAM_UTF8_STRING,
    BytePtr,
    CStr,
    ImmBytePtr,
    Opaque,
    OpenSslLib,
    OsslParam,
)


comptime TICKET_KEY_NAME_LEN: Int = 16
comptime TICKET_KEY_AES_LEN: Int = 32
comptime TICKET_KEY_HMAC_LEN: Int = 32
comptime TICKET_KEY_TOTAL_LEN: Int = 80


struct TicketKey(Copyable, Deinitable, Movable, Send):
    """80-byte RFC 5077 / TLS 1.3 session ticket encryption and HMAC key."""

    var name: Array[UInt8, TICKET_KEY_NAME_LEN]
    var aes_key: Array[UInt8, TICKET_KEY_AES_LEN]
    var hmac_key: Array[UInt8, TICKET_KEY_HMAC_LEN]

    def __init__(
        out self,
        var name: Array[UInt8, TICKET_KEY_NAME_LEN],
        var aes_key: Array[UInt8, TICKET_KEY_AES_LEN],
        var hmac_key: Array[UInt8, TICKET_KEY_HMAC_LEN],
    ):
        self.name = name^
        self.aes_key = aes_key^
        self.hmac_key = hmac_key^

    def __init__(out self, *, copy: Self):
        self.name = copy.name.copy()
        self.aes_key = copy.aes_key.copy()
        self.hmac_key = copy.hmac_key.copy()

    def __deinit__(deinit self):
        secure_zero(Span(self.name))
        secure_zero(Span(self.aes_key))
        secure_zero(Span(self.hmac_key))

    @staticmethod
    def generate() raises TlsError -> Self:
        """Generates a cryptographically random 80-byte ticket key using the shared default OpenSSL 3.x backend.
        """
        return Self.generate(OpenSsl3Backend.shared())

    @staticmethod
    def generate(backend: OpenSsl3Backend) raises TlsError -> Self:
        """Generates a cryptographically random 80-byte ticket key via `RAND_bytes_ex`.
        """
        ref lib = backend.lib()
        var lctx = lib.libctx()
        var buf = Array[UInt8, TICKET_KEY_TOTAL_LEN](fill=UInt8(0))
        var buf_ptr = Pointer(to=buf[0]).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var rc = lib.rand_bytes_ex(
            lctx, buf_ptr, c_size_t(TICKET_KEY_TOTAL_LEN), c_uint(0)
        )
        if rc != 1:
            _ = lib.drain_errors()
            lib.openssl_cleanse(
                buf_ptr.unsafe_bitcast[NoneType](),
                c_size_t(TICKET_KEY_TOTAL_LEN),
            )
            raise TlsError.OPENSSL_ERROR

        var name = Array[UInt8, TICKET_KEY_NAME_LEN](uninitialized=True)
        var aes_key = Array[UInt8, TICKET_KEY_AES_LEN](uninitialized=True)
        var hmac_key = Array[UInt8, TICKET_KEY_HMAC_LEN](uninitialized=True)
        var src_imm = buf_ptr.as_imm()
        unsafe_memcpy(
            dest=Pointer(to=name[0]),
            src=src_imm,
            count=TICKET_KEY_NAME_LEN,
        )
        unsafe_memcpy(
            dest=Pointer(to=aes_key[0]),
            src=src_imm.unsafe_offset(TICKET_KEY_NAME_LEN),
            count=TICKET_KEY_AES_LEN,
        )
        unsafe_memcpy(
            dest=Pointer(to=hmac_key[0]),
            src=src_imm.unsafe_offset(TICKET_KEY_NAME_LEN + TICKET_KEY_AES_LEN),
            count=TICKET_KEY_HMAC_LEN,
        )

        lib.openssl_cleanse(
            buf_ptr.unsafe_bitcast[NoneType](), c_size_t(TICKET_KEY_TOTAL_LEN)
        )
        return Self(name^, aes_key^, hmac_key^)

    @staticmethod
    def from_bytes(bytes: Span[UInt8, _]) raises TlsError -> Self:
        """Constructs a `TicketKey` from an 80-byte `[name(16) || aes(32) || hmac(32)]` slice.
        """
        if len(bytes) != TICKET_KEY_TOTAL_LEN:
            raise TlsError.INVALID_CONFIG
        var name = Array[UInt8, TICKET_KEY_NAME_LEN](uninitialized=True)
        var aes_key = Array[UInt8, TICKET_KEY_AES_LEN](uninitialized=True)
        var hmac_key = Array[UInt8, TICKET_KEY_HMAC_LEN](uninitialized=True)
        var src_imm = bytes.unsafe_ptr().as_imm()
        unsafe_memcpy(
            dest=Pointer(to=name[0]),
            src=src_imm,
            count=TICKET_KEY_NAME_LEN,
        )
        unsafe_memcpy(
            dest=Pointer(to=aes_key[0]),
            src=src_imm.unsafe_offset(TICKET_KEY_NAME_LEN),
            count=TICKET_KEY_AES_LEN,
        )
        unsafe_memcpy(
            dest=Pointer(to=hmac_key[0]),
            src=src_imm.unsafe_offset(TICKET_KEY_NAME_LEN + TICKET_KEY_AES_LEN),
            count=TICKET_KEY_HMAC_LEN,
        )
        return Self(name^, aes_key^, hmac_key^)

    def name_matches(self, key_name: BytePtr) -> Bool:
        """Constant-time 16-byte key-name comparison via `perno.spi.constant_time_eq`.
        """
        var candidate = Span[mut=False, UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=key_name.as_imm(), length=TICKET_KEY_NAME_LEN
        )
        return constant_time_eq(Span(self.name), candidate)

    def name_matches(self, key_name: Span[mut=False, UInt8, _]) -> Bool:
        """Constant-time key-name comparison against a byte span via `perno.spi.constant_time_eq`.
        """
        return constant_time_eq(Span(self.name), key_name)


def _cleanse_ticket_key(ref lib: OpenSslLib, mut k: TicketKey):
    lib.openssl_cleanse(
        Pointer(to=k.name[0])
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        c_size_t(TICKET_KEY_NAME_LEN),
    )
    lib.openssl_cleanse(
        Pointer(to=k.aes_key[0])
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        c_size_t(TICKET_KEY_AES_LEN),
    )
    lib.openssl_cleanse(
        Pointer(to=k.hmac_key[0])
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        c_size_t(TICKET_KEY_HMAC_LEN),
    )


struct TicketKeySnapshot(Deinitable, Movable):
    """Immutable snapshot of `[primary, previous...]` ticket keys for C callbacks.
    """

    var _backend: OpenSsl3Backend
    var keys: List[TicketKey]

    def __init__(
        out self, var backend: OpenSsl3Backend, var keys: List[TicketKey]
    ):
        self._backend = backend^
        self.keys = keys^

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        for i in range(len(self.keys)):
            _cleanse_ticket_key(lib, self.keys[i])


struct TicketKeyRing(Copyable, Deinitable, Movable, Send, Sync):
    """Rotating ring of session ticket encryption/decryption keys (`OPENSSL_cleanse` on deinit).
    """

    comptime DEFAULT_MAX_PREVIOUS: Int = 4

    var _backend: OpenSsl3Backend
    var _primary: TicketKey
    var _previous: List[TicketKey]
    var _max_previous: Int

    def __init__(
        out self,
        backend: OpenSsl3Backend,
        max_previous: Int = Self.DEFAULT_MAX_PREVIOUS,
    ) raises TlsError:
        if max_previous < 0:
            raise TlsError.INVALID_CONFIG
        self._backend = backend.copy()
        self._primary = TicketKey.generate(backend)
        self._previous = List[TicketKey]()
        self._max_previous = max_previous

    def __init__(
        out self,
        backend: OpenSsl3Backend,
        var primary: TicketKey,
        max_previous: Int = Self.DEFAULT_MAX_PREVIOUS,
    ) raises TlsError:
        if max_previous < 0:
            raise TlsError.INVALID_CONFIG
        self._backend = backend.copy()
        self._primary = primary^
        self._previous = List[TicketKey]()
        self._max_previous = max_previous

    def __init__(out self, *, copy: Self):
        self._backend = copy._backend.copy()
        self._primary = copy._primary.copy()
        self._previous = List[TicketKey](capacity=len(copy._previous))
        for i in range(len(copy._previous)):
            self._previous.append(copy._previous[i].copy())
        self._max_previous = copy._max_previous

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        _cleanse_ticket_key(lib, self._primary)
        for i in range(len(self._previous)):
            _cleanse_ticket_key(lib, self._previous[i])

    def rotate(mut self, var new_primary: TicketKey):
        """Promotes `new_primary` to primary, retaining up to `_max_previous` older keys.
        """
        ref lib = self._backend.lib()
        if self._max_previous > 0:
            var new_prev = List[TicketKey](
                capacity=min(len(self._previous) + 1, self._max_previous)
            )
            new_prev.append(self._primary.copy())
            var keep = min(len(self._previous), self._max_previous - 1)
            for i in range(keep):
                new_prev.append(self._previous[i].copy())
            for i in range(len(self._previous)):
                _cleanse_ticket_key(lib, self._previous[i])
            self._previous = new_prev^
        else:
            for i in range(len(self._previous)):
                _cleanse_ticket_key(lib, self._previous[i])
            self._previous.clear()
        _cleanse_ticket_key(lib, self._primary)
        self._primary = new_primary^

    def rotate_random(mut self) raises TlsError:
        var next_key = TicketKey.generate(self._backend)
        self.rotate(next_key^)

    @inline(.always)
    def primary(ref self) -> ref[self] TicketKey:
        return self._primary

    @inline(.always)
    def previous_len(self) -> Int:
        return len(self._previous)

    @inline(.always)
    def total_keys(self) -> Int:
        return 1 + len(self._previous)

    def snapshot(self) -> TicketKeySnapshot:
        """Creates an immutable key snapshot for an `SSL_CTX` generation."""
        var keys = List[TicketKey](capacity=1 + len(self._previous))
        keys.append(self._primary.copy())
        for i in range(len(self._previous)):
            keys.append(self._previous[i].copy())
        return TicketKeySnapshot(self._backend.copy(), keys^)


@inline(.always)
def _init_hmac_sha256(
    lib: OpenSslLib,
    mac_ctx: Opaque,
    key: TicketKey,
) -> Bool:
    var digest_key = StaticString("digest")
    var sha256_val = StaticString("SHA256")
    var key_cstr = CStr(
        unsafe_from_ptr=digest_key.as_c_string_span()
        .ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var val_ptr = (
        sha256_val.unsafe_ptr()
        .unsafe_bitcast[NoneType]()
        .unsafe_mut_cast[True]()
        .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    var params = Array[OsslParam, 2](fill=OsslParam())
    params[0] = OsslParam(
        key=Optional(key_cstr),
        data_type=OSSL_PARAM_UTF8_STRING,
        data=Optional(val_ptr),
        data_size=c_size_t(6),
        return_size=c_size_t(0),
    )
    params[1] = OsslParam()

    var hmac_ptr = (
        Pointer(to=key.hmac_key[0])
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var params_ptr = (
        Pointer(to=params[0])
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var rc = lib.evp_mac_init(
        mac_ctx,
        Optional(hmac_ptr),
        c_size_t(TICKET_KEY_HMAC_LEN),
        Optional(params_ptr),
    )
    _ = key_cstr
    _ = params[0]
    if rc != 1:
        _ = lib.drain_errors()
        return False
    return True


def handle_ticket_key_evp_cb(
    lib: OpenSslLib,
    snapshot: TicketKeySnapshot,
    key_name: BytePtr,
    iv: BytePtr,
    cipher_ctx: Opaque,
    mac_ctx: Opaque,
    enc: c_int,
) -> c_int:
    """Strictly synchronous, non-throwing OpenSSL 3.x `SSL_CTX_set_tlsext_ticket_key_evp_cb` body.
    """
    if len(snapshot.keys) == 0:
        return c_int(-1)

    guard case .some(cipher) = lib.evp_aes_256_cbc() else:
        _ = lib.drain_errors()
        return c_int(-1)

    if enc == 1:
        guard case .some(lctx) = lib._libctx else:
            return c_int(-1)
        if lib.rand_bytes_ex(lctx, iv, c_size_t(16), c_uint(0)) != 1:
            _ = lib.drain_errors()
            return c_int(-1)

        ref primary = snapshot.keys[0]
        unsafe_memcpy(
            dest=key_name,
            src=Pointer(to=primary.name[0]).as_imm(),
            count=TICKET_KEY_NAME_LEN,
        )

        var aes_ptr = (
            Pointer(to=primary.aes_key[0])
            .as_imm()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var iv_imm = iv.as_imm()
        if (
            lib.evp_encrypt_init_ex(
                cipher_ctx,
                Optional(cipher),
                None,
                Optional(aes_ptr),
                Optional(iv_imm),
            )
            != 1
        ):
            _ = lib.drain_errors()
            return c_int(-1)

        if not _init_hmac_sha256(lib, mac_ctx, primary):
            return c_int(-1)
        return c_int(1)

    # enc == 0: decrypt and optionally trigger ticket renewal if matched key is non-primary
    var match_idx = -1
    for i in range(len(snapshot.keys)):
        if snapshot.keys[i].name_matches(key_name):
            match_idx = i
            break

    if match_idx < 0:
        return c_int(0)

    ref matched = snapshot.keys[match_idx]
    if not _init_hmac_sha256(lib, mac_ctx, matched):
        return c_int(-1)

    var aes_ptr = (
        Pointer(to=matched.aes_key[0])
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var iv_imm = iv.as_imm()
    if (
        lib.evp_decrypt_init_ex(
            cipher_ctx,
            Optional(cipher),
            None,
            Optional(aes_ptr),
            Optional(iv_imm),
        )
        != 1
    ):
        _ = lib.drain_errors()
        return c_int(-1)

    return c_int(2) if match_idx > 0 else c_int(1)
