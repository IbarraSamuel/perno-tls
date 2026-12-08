from perno.io.tcp import OwnedReadHalf, OwnedWriteHalf
from perno.io.traits import Io

from perno_tls import ClosingTlsWriteHalf


def _drop_closing_tls_write_half[
    io_origin: MutOrigin, I: Io
](
    var g: ClosingTlsWriteHalf[
        io_origin=io_origin, R=OwnedReadHalf, W=OwnedWriteHalf, I=I
    ]
):
    pass


def main():
    pass
