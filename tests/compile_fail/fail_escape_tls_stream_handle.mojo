from perno.io.tcp import TcpStream
from perno.io.traits import Io

from perno_tls import ClosingTlsStream


def _escape_handle_past_closing_tls_stream[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]):
    var h = g.__enter__()
    g^.abort()
    _ = h.is_poisoned()


def main():
    pass
