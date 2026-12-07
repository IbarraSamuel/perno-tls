from perno.io.traits import Io

from perno_tls import ClosingTlsListener


def _drop_closing_tls_listener[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsListener[io_origin=io_origin, I=I]):
    pass


def main():
    pass
