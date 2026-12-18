"""Internal Mojo 1.3.0 Compatibility Shim (`perno_tls._compat`).

Centralizes compiler-version-sensitive Mojo stdlib bindings and tested toolchain
version metadata so compiler upgrades touch one isolated compatibility layer.
"""

from std.builtin.rebind import downcast, rebind_var
from std.memory import forget_deinit
from std.sys.compile import optimization_level, sanitize_address

comptime PERNO_TLS_VERSION: StaticString = "0.2.0"
comptime TESTED_MOJO_MIN_VERSION: StaticString = "1.3.0"
comptime TESTED_MOJO_SNAPSHOT: StaticString = "1.3.0"
