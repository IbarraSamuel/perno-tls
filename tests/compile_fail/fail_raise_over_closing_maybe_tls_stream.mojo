from perno.core.error import IoError
from perno.io.tcp import TcpStream
from perno.io.traits import Io

from perno_tls import ClosingMaybeTlsStream


def _may_fail() raises IoError:
    raise IoError.AGAIN


def _raise_over_closing_maybe_tls_stream[
    io_origin: MutOrigin, I: Io
](
    var g: ClosingMaybeTlsStream[io_origin=io_origin, S=TcpStream, I=I]
) raises IoError:
    _may_fail()
    g^.close()


def main() raises:
    pass
