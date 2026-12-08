from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io

from perno_tls import ClosingTlsReadHalf


def _drop_closing_tls_read_half[
    io_origin: MutOrigin, I: Io
](
    var g: ClosingTlsReadHalf[
        io_origin=io_origin, R=OwnedReadHalf, W=OwnedWriteHalf, I=I
    ]
):
    pass


def main():
    pass
