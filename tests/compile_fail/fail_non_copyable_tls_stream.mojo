from perno.io.tcp import TcpStream

from perno_tls import TlsStream


def _require_copyable[T: Copyable](x: T):
    pass


def _copy_tls_stream(var s: TlsStream[TcpStream]):
    _require_copyable(s)


def main():
    pass
