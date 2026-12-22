"""Bounded LRU + TTL client `SSL_SESSION` cache with deterministic clock & refcount cleanup."""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import c_long
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)

from perno.spi import Send, SpinLock, Sync
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.config import SessionCacheConfig, SessionCacheMode
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import BytePtr, ImmBytePtr, Opaque, OpenSslLib


def make_session_cache_key(
    host_or_sni: StringSpan, port: UInt16, alpn_csv: StringSpan
) -> String:
    """Builds a collision-free cache key from `(host_or_sni, port, alpn_csv)`.
    """
    return (
        String(host_or_sni) + "\x00" + String(port) + "\x00" + String(alpn_csv)
    )


def format_alpn_csv(protocols: List[String]) -> String:
    """Formats an ALPN protocol list into a comma-separated string for cache keys.
    """
    if len(protocols) == 0:
        return String()
    var out = protocols[0]
    for i in range(1, len(protocols)):
        out += ","
        out += protocols[i]
    return out^


struct _CacheNode(Copyable, Movable):
    var key: String
    var der: List[UInt8]
    var expires_at_ns: UInt64
    var prev: Int
    var next: Int
    var alive: Bool

    def __init__(out self):
        self.key = String()
        self.der = List[UInt8]()
        self.expires_at_ns = 0
        self.prev = -1
        self.next = -1
        self.alive = False


def _serialize_ssl_session(
    ref lib: OpenSslLib, sess: Opaque
) -> Optional[List[UInt8]]:
    """Serializes an `SSL_SESSION*` to DER bytes so cached sessions never alias across threads.
    """
    var n = Int(lib.i2d_ssl_session(sess, None))
    if n <= 0:
        _ = lib.drain_errors()
        return None
    var der = List[UInt8](length=n, fill=UInt8(0))
    var out_p: Optional[BytePtr] = Optional(
        der.unsafe_ptr().unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    )
    var wrote = Int(
        lib.i2d_ssl_session(
            sess,
            Optional(
                Pointer(to=out_p).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
    )
    _ = out_p
    if wrote <= 0:
        _ = lib.drain_errors()
        return None
    if wrote < n:
        der.resize(wrote, UInt8(0))
    return Optional(der^)


def _deserialize_ssl_session(
    ref lib: OpenSslLib, ref der: List[UInt8]
) -> Optional[Opaque]:
    """Deserializes DER bytes into a fresh, unshared `SSL_SESSION*` owned by the caller.
    """
    if len(der) == 0:
        return None
    var p: ImmBytePtr = (
        der.unsafe_ptr().as_imm().unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var pp = Pointer(to=p).unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
    var sess_opt = lib.d2i_ssl_session(None, pp, c_long(len(der)))
    _ = p
    if not sess_opt:
        _ = lib.drain_errors()
        return None
    return sess_opt


struct SessionCacheState(Deinitable, not Movable):
    """Internal bounded LRU + TTL table of OpenSSL `SSL_SESSION*` handles."""

    var _backend: OpenSsl3Backend
    var _config: SessionCacheConfig
    var _lock: SpinLock
    var _nodes: List[_CacheNode]
    var _free_slots: List[Int]
    var _index: Dict[String, Int]
    var _head: Int
    var _tail: Int
    var _count: Int

    @staticmethod
    def init_in_place(
        ptr: MutPointer[Self, _],
        var backend: OpenSsl3Backend,
        config: SessionCacheConfig,
    ):
        def _init_spin() -> SpinLock:
            return SpinLock()

        Pointer(to=ptr[]._backend).unsafe_write(backend^)
        Pointer(to=ptr[]._config).unsafe_write(config)
        Pointer(to=ptr[]._lock).unsafe_write(init_with=_init_spin)
        Pointer(to=ptr[]._nodes).unsafe_write(List[_CacheNode]())
        Pointer(to=ptr[]._free_slots).unsafe_write(List[Int]())
        Pointer(to=ptr[]._index).unsafe_write(Dict[String, Int]())
        ptr[]._head = -1
        ptr[]._tail = -1
        ptr[]._count = 0

    def __init__(
        out self, var backend: OpenSsl3Backend, config: SessionCacheConfig
    ):
        self._backend = backend^
        self._config = config
        self._lock = SpinLock()
        self._nodes = List[_CacheNode]()
        self._free_slots = List[Int]()
        self._index = Dict[String, Int]()
        self._head = -1
        self._tail = -1
        self._count = 0

    def __deinit__(deinit self):
        self._clear_unlocked()

    def _unlink_unlocked(mut self, slot: Int):
        var p = self._nodes[slot].prev
        var n = self._nodes[slot].next
        if p >= 0:
            self._nodes[p].next = n
        else:
            self._head = n
        if n >= 0:
            self._nodes[n].prev = p
        else:
            self._tail = p
        self._nodes[slot].prev = -1
        self._nodes[slot].next = -1

    def _push_front_unlocked(mut self, slot: Int):
        self._nodes[slot].prev = -1
        self._nodes[slot].next = self._head
        if self._head >= 0:
            self._nodes[self._head].prev = slot
        else:
            self._tail = slot
        self._head = slot

    def _evict_slot_unlocked(mut self, slot: Int):
        self._unlink_unlocked(slot)
        self._nodes[slot].der.clear()
        var k = self._nodes[slot].key
        self._nodes[slot].key = String()
        self._nodes[slot].expires_at_ns = 0
        self._nodes[slot].alive = False
        _ = self._index.pop(k, -1)
        self._free_slots.append(slot)
        self._count -= 1

    def _evict_expired_from_tail_unlocked(mut self, now_ns: UInt64):
        while self._tail >= 0:
            var t = self._tail
            if now_ns >= self._nodes[t].expires_at_ns:
                self._evict_slot_unlocked(t)
            else:
                break

    def _clear_unlocked(mut self):
        for i in range(len(self._nodes)):
            if self._nodes[i].alive:
                self._nodes[i].der.clear()
                self._nodes[i].key = String()
                self._nodes[i].alive = False
                self._nodes[i].prev = -1
                self._nodes[i].next = -1
        self._nodes.clear()
        self._free_slots.clear()
        self._index.clear()
        self._head = -1
        self._tail = -1
        self._count = 0

    @inline(.always)
    def _is_shared(self) -> Bool:
        return self._config.mode == SessionCacheMode.SHARED

    def put_raw(
        mut self, key: StringSpan, sess: Opaque, now_ns: UInt64
    ) -> Bool:
        """Serializes `sess` into DER bytes and takes ownership of OpenSSL's reference.

        Storing DER bytes instead of raw `SSL_SESSION*` guarantees every resumed
        connection receives an isolated `SSL_SESSION*` (eliminating cross-thread
        `SSL_SESSION`/`peer_chain` mutation and refcount races in OpenSSL 3.x).
        Returns `False` if the cache is disabled (`max_entries == 0` or `ttl == 0`)
        or serialization fails; in that case the caller retains ownership of `sess`.
        """
        var max_entries = self._config.max_entries
        var ttl_ns = self._config.ttl.as_ns()
        if max_entries <= 0 or ttl_ns == 0:
            return False

        ref lib = self._backend.lib()
        guard case .some(var der) = _serialize_ssl_session(lib, sess) else:
            return False

        var shared = self._is_shared()
        if shared:
            self._lock.lock()

        var expires = now_ns + ttl_ns
        if expires < now_ns:
            expires = UInt64.max

        var key_str = String(key)
        var existing = self._index.get(key_str)
        if case .some(slot) = existing:
            self._nodes[slot].der = der^
            self._nodes[slot].expires_at_ns = expires
            self._unlink_unlocked(slot)
            self._push_front_unlocked(slot)
            if shared:
                self._lock.unlock()
            lib.ssl_session_free(sess)
            return True

        if self._count >= max_entries:
            self._evict_expired_from_tail_unlocked(now_ns)
            while self._count >= max_entries and self._tail >= 0:
                self._evict_slot_unlocked(self._tail)

        var slot: Int
        if len(self._free_slots) > 0:
            slot = self._free_slots.pop()
        else:
            slot = len(self._nodes)
            self._nodes.append(_CacheNode())

        self._nodes[slot].key = key_str
        self._nodes[slot].der = der^
        self._nodes[slot].expires_at_ns = expires
        self._nodes[slot].alive = True
        self._push_front_unlocked(slot)
        self._index[key_str^] = slot
        self._count += 1

        if shared:
            self._lock.unlock()
        lib.ssl_session_free(sess)
        return True

    def get(mut self, key: StringSpan, now_ns: UInt64) -> Optional[Opaque]:
        """Looks up a non-expired entry, promotes to MRU, and returns a fresh `SSL_SESSION*`.
        """
        if self._config.max_entries <= 0 or self._config.ttl.as_ns() == 0:
            return None

        var shared = self._is_shared()
        if shared:
            self._lock.lock()

        var key_str = String(key)
        var found = self._index.get(key_str)
        guard case .some(slot) = found else:
            if shared:
                self._lock.unlock()
            return None

        if now_ns >= self._nodes[slot].expires_at_ns:
            self._evict_slot_unlocked(slot)
            if shared:
                self._lock.unlock()
            return None

        if len(self._nodes[slot].der) == 0:
            self._evict_slot_unlocked(slot)
            if shared:
                self._lock.unlock()
            return None

        self._unlink_unlocked(slot)
        self._push_front_unlocked(slot)
        var der = self._nodes[slot].der.copy()

        if shared:
            self._lock.unlock()

        ref lib = self._backend.lib()
        return _deserialize_ssl_session(lib, der)

    def clear(mut self):
        var shared = self._is_shared()
        if shared:
            self._lock.lock()
        self._clear_unlocked()
        if shared:
            self._lock.unlock()

    def len(mut self) -> Int:
        var shared = self._is_shared()
        if shared:
            self._lock.lock()
        var c = self._count
        if shared:
            self._lock.unlock()
        return c


struct _SessionCacheBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var state: SessionCacheState

    def __init__(
        out self, var backend: OpenSsl3Backend, config: SessionCacheConfig
    ):
        self.refs = Atomic[UInt64](UInt64(1))
        self.state = SessionCacheState(backend^, config)


struct SessionCache(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe (or shard-local) atomic-refcounted bounded LRU+TTL client session cache.
    """

    var _box: MutPointer[_SessionCacheBox, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        backend: OpenSsl3Backend,
        config: SessionCacheConfig = SessionCacheConfig(),
    ) raises TlsError:
        if config.max_entries < 0:
            raise TlsError.INVALID_CONFIG
        var layout = Layout[_SessionCacheBox].single()
        var mem = alloc(layout)
        var ptr = mem^.into_thin().unsafe_leak()

        def _init_atomic_one() -> Atomic[UInt64]:
            return Atomic[UInt64](UInt64(1))

        Pointer(to=ptr[].refs).unsafe_write(init_with=_init_atomic_one)
        SessionCacheState.init_in_place(
            Pointer(to=ptr[].state), backend.copy(), config
        )
        self._box = ptr

    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    def __deinit__(deinit self):
        if self._box[].refs.fetch_sub[ordering=.acquire_release](
            UInt64(1)
        ) == UInt64(1):
            self._box.unsafe_deinit_pointee()
            dealloc(
                ThinAllocation[_SessionCacheBox](
                    unsafe_owned_ptr=self._box
                ).unsafe_with_layout(Layout[_SessionCacheBox].single())
            )

    @inline(.always)
    def put(self, key: StringSpan, sess: Opaque, now_ns: UInt64) -> Bool:
        """Transfers OpenSSL's `SSL_SESSION*` reference into the cache (`new_session_cb` returns 1).
        """
        return self._box[].state.put_raw(key, sess, now_ns)

    @inline(.always)
    def get(self, key: StringSpan, now_ns: UInt64) -> Optional[Opaque]:
        """Returns a refcounted `SSL_SESSION*` (`SSL_SESSION_up_ref` called) if present and unexpired.
        """
        return self._box[].state.get(key, now_ns)

    @inline(.always)
    def clear(self):
        self._box[].state.clear()

    @inline(.always)
    def len(self) -> Int:
        return self._box[].state.len()

    @inline(.always)
    def capacity(self) -> Int:
        return self._box[].state._config.max_entries

    @inline(.always)
    def mode(self) -> SessionCacheMode:
        return self._box[].state._config.mode

    @inline(.always)
    def state_ptr(
        self,
    ) -> MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]:
        return Pointer(to=self._box[].state).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()

    def clone_isolated(self) raises TlsError -> Self:
        """Creates an independent `SessionCacheMode.SHARD_LOCAL` cache with identical capacity/TTL.
        """
        var cfg = SessionCacheConfig(
            max_entries=self._box[].state._config.max_entries,
            ttl=self._box[].state._config.ttl,
            mode=SessionCacheMode.SHARD_LOCAL,
        )
        return Self(self._box[].state._backend.copy(), cfg)
