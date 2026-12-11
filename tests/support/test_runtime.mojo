"""Test-only runtime dispatch and POSIX pthread helpers using public `perno` facades."""

from std.ffi import c_int, external_call
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys import CompilationTarget

from perno import RuntimeConfig
from perno.experimental import LinuxProactorKind, probe_linux_proactor_kind
from perno.spi import (
    DefaultProactor,
    EpollProactor,
    IoUringProactor,
    KqueueProactor,
    Proactor,
    Runtime,
)


comptime TestThreadStartFn = def(
    MutOpaquePointer[MutUntrackedOrigin]
) thin -> MutOpaquePointer[MutUntrackedOrigin]


trait LiveRuntimeApp:
    """Stateful test application run across the active platform proactor."""

    comptime Result: Movable & Deinitable

    def run[P: Proactor](mut self, mut rt: Runtime[P]) raises -> Self.Result:
        ...


def run_live_runtime[
    A: LiveRuntimeApp
](mut app: A, config: RuntimeConfig = RuntimeConfig()) raises -> A.Result:
    """Dispatches `app.run` on `io_uring`/`epoll` (Linux) or `kqueue` (macOS).
    """
    comptime if CompilationTarget.is_linux():
        var kind: LinuxProactorKind
        try:
            kind = probe_linux_proactor_kind(config.proactor_config)
        except err:
            raise err.to_error()
        if kind == LinuxProactorKind.IO_URING:
            with Runtime[IoUringProactor](config) as rt:
                return app.run(rt[])
        with Runtime[EpollProactor](config) as rt:
            return app.run(rt[])
    elif CompilationTarget.is_macos():
        with Runtime[KqueueProactor](config) as rt:
            return app.run(rt[])
    else:
        with Runtime[DefaultProactor](config) as rt:
            return app.run(rt[])


struct TestThread(Deinitable, Movable):
    """Minimal RAII wrapper around POSIX `pthread_create` / `pthread_join` for tests.
    """

    var _handle: UInt
    var _active: Bool

    def __init__(out self):
        self._handle = 0
        self._active = False

    def __init__(out self, *, deinit move: Self):
        self._handle = move._handle
        self._active = move._active

    @staticmethod
    def spawn(
        start_routine: TestThreadStartFn,
        arg: MutOpaquePointer[MutUntrackedOrigin],
    ) raises -> Self:
        var t = Self()
        var handle: UInt = 0
        var null_attr = Optional[MutOpaquePointer[MutUntrackedOrigin]]()
        var rc = external_call["pthread_create", c_int](
            Pointer(to=handle), null_attr, start_routine, arg
        )
        if rc != 0:
            raise Error(t"pthread_create failed with code {rc}")
        t._handle = handle
        t._active = True
        return t^

    def join(mut self) -> Int32:
        if not self._active:
            return 0
        self._active = False
        var null_ret = Optional[
            MutPointer[
                Optional[MutOpaquePointer[MutUntrackedOrigin]],
                MutUntrackedOrigin,
            ]
        ]()
        return external_call["pthread_join", c_int](self._handle, null_ret)

    def __deinit__(deinit self):
        if self._active:
            var null_ret = Optional[
                MutPointer[
                    Optional[MutOpaquePointer[MutUntrackedOrigin]],
                    MutUntrackedOrigin,
                ]
            ]()
            _ = external_call["pthread_join", c_int](self._handle, null_ret)
