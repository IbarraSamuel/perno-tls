from perno.io.tcp import TcpStream
from perno.io.traits import Io

from perno_tls import ClosingMaybeTlsStream


def _drop_closing_maybe_tls_stream[
    io_origin: MutOrigin, I: Io
](var g: ClosingMaybeTlsStream[io_origin=io_origin, S=TcpStream, I=I]):
    pass


def main():
    pass
