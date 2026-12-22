"""Opt-in TLS runtime statistics (`TlsRuntimeStats`) and thread-safe atomic collector (`TlsStatsCollector`)."""

from std.atomic import Atomic
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
)

from perno.spi import Send, Sync


struct TlsRuntimeStats(Copyable, Defaultable, Movable, Send, Writable):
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


struct _AtomicTlsStatsBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var handshakes_completed: Atomic[UInt64]
    var handshakes_resumed: Atomic[UInt64]
    var handshakes_failed: Atomic[UInt64]
    var bytes_encrypted: Atomic[UInt64]
    var bytes_decrypted: Atomic[UInt64]
    var active_sessions: Atomic[UInt64]


def _alloc_stats_box() -> (
    MutPointer[_AtomicTlsStatsBox, MutUnsafeUntrackedOrigin]
):
    var layout = Layout[_AtomicTlsStatsBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    def _init_one() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    def _init_zero() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(0))

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_one)
    Pointer(to=ptr[].handshakes_completed).unsafe_write(init_with=_init_zero)
    Pointer(to=ptr[].handshakes_resumed).unsafe_write(init_with=_init_zero)
    Pointer(to=ptr[].handshakes_failed).unsafe_write(init_with=_init_zero)
    Pointer(to=ptr[].bytes_encrypted).unsafe_write(init_with=_init_zero)
    Pointer(to=ptr[].bytes_decrypted).unsafe_write(init_with=_init_zero)
    Pointer(to=ptr[].active_sessions).unsafe_write(init_with=_init_zero)
    return ptr


@inline(.always)
def _release_stats_box(
    box: MutPointer[_AtomicTlsStatsBox, MutUnsafeUntrackedOrigin],
):
    if box[].refs.fetch_sub[ordering=.acquire_release](UInt64(1)) == UInt64(1):
        box.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[_AtomicTlsStatsBox](
                unsafe_owned_ptr=box
            ).unsafe_with_layout(Layout[_AtomicTlsStatsBox].single())
        )


struct TlsStatsCollector(Copyable, Deinitable, Movable, Send, Sync):
    """Thread-safe, wait-free atomic collector producing `TlsRuntimeStats` snapshots.

    Allocated once per `TlsAcceptor` / `TlsConnector` only when
    `TlsConfig(enable_stats=True)` is set (zero overhead when disabled).
    """

    var _box: MutPointer[_AtomicTlsStatsBox, MutUnsafeUntrackedOrigin]

    def __init__(out self):
        self._box = _alloc_stats_box()

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    @inline(.always)
    def __deinit__(deinit self):
        _release_stats_box(self._box)

    @inline(.always)
    def record_handshake(self, resumed: Bool):
        _ = self._box[].handshakes_completed.fetch_add[ordering=.relaxed](
            UInt64(1)
        )
        if resumed:
            _ = self._box[].handshakes_resumed.fetch_add[ordering=.relaxed](
                UInt64(1)
            )
        _ = self._box[].active_sessions.fetch_add[ordering=.relaxed](UInt64(1))

    @inline(.always)
    def record_handshake_failure(self):
        _ = self._box[].handshakes_failed.fetch_add[ordering=.relaxed](
            UInt64(1)
        )

    @inline(.always)
    def record_session_closed(self):
        var cur = self._box[].active_sessions.load[ordering=.relaxed]()
        while cur > UInt64(0):
            if self._box[].active_sessions.compare_exchange[
                success_ordering=.relaxed, failure_ordering=.relaxed
            ](cur, cur - UInt64(1)):
                break

    @inline(.always)
    def record_encrypted(self, n: Int):
        if n > 0:
            _ = self._box[].bytes_encrypted.fetch_add[ordering=.relaxed](
                UInt64(n)
            )

    @inline(.always)
    def record_decrypted(self, n: Int):
        if n > 0:
            _ = self._box[].bytes_decrypted.fetch_add[ordering=.relaxed](
                UInt64(n)
            )

    @inline(.always)
    def reset(self):
        self._box[].handshakes_completed.store[ordering=.relaxed](UInt64(0))
        self._box[].handshakes_resumed.store[ordering=.relaxed](UInt64(0))
        self._box[].handshakes_failed.store[ordering=.relaxed](UInt64(0))
        self._box[].bytes_encrypted.store[ordering=.relaxed](UInt64(0))
        self._box[].bytes_decrypted.store[ordering=.relaxed](UInt64(0))
        self._box[].active_sessions.store[ordering=.relaxed](UInt64(0))

    @inline(.always)
    def snapshot(self) -> TlsRuntimeStats:
        var out = TlsRuntimeStats()
        out.handshakes_completed = self._box[].handshakes_completed.load[
            ordering=.acquire
        ]()
        out.handshakes_resumed = self._box[].handshakes_resumed.load[
            ordering=.acquire
        ]()
        out.handshakes_failed = self._box[].handshakes_failed.load[
            ordering=.acquire
        ]()
        out.bytes_encrypted = self._box[].bytes_encrypted.load[
            ordering=.acquire
        ]()
        out.bytes_decrypted = self._box[].bytes_decrypted.load[
            ordering=.acquire
        ]()
        out.active_sessions = self._box[].active_sessions.load[
            ordering=.acquire
        ]()
        return out^
