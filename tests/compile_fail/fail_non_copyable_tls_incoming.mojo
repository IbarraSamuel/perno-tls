from perno_tls import TlsIncoming


def _require_copyable[T: Copyable](x: T):
    pass


def _copy_tls_incoming(var inc: TlsIncoming):
    _require_copyable(inc)


def main():
    pass
