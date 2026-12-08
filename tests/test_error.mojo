"""M1 tests for `TlsError` (4B `TrivialRegisterPassable`), `IoError` roundtrip, and `TlsErrorContext`."""

from std.ffi import c_ulong
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.core.error import IoError
from perno_tls.error import (
    ERR_LIB_OFFSET,
    ERR_LIB_SSL,
    ERR_LIB_X509,
    SSL_R_UNEXPECTED_EOF_WHILE_READING,
    TlsError,
    TlsErrorCode,
    TlsErrorContext,
    TlsLastError,
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_HOSTNAME_MISMATCH,
    X509_V_ERR_IP_ADDRESS_MISMATCH,
    X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN,
    X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
    X509_V_OK,
    drain_openssl_error_queue,
    err_get_lib,
    err_get_reason,
    is_unexpected_eof_ossl_err,
    map_x509_verify_error,
)


def test_layout_and_traits() raises:
    comptime assert size_of[TlsError]() == 4
    comptime assert size_of[TlsLastError]() == 16
    comptime assert conforms_to(TlsError, TrivialRegisterPassable)
    comptime assert conforms_to(TlsLastError, TrivialRegisterPassable)

    var ok = TlsError()
    assert_true(ok.is_ok())
    assert_equal(ok, TlsError.OK)
    assert_false(ok.is_io_error())
    assert_true(ok.as_io_error() is None)


def test_lossless_io_error_roundtrip() raises:
    var io_codes: List[IoError] = [
        IoError.AGAIN,
        IoError.TIMED_OUT,
        IoError.STOPPED,
        IoError.CANCELED,
        IoError.CONNRESET,
        IoError.CONNABORTED,
        IoError.PIPE,
        IoError.EOF,
        IoError.PERM,
        IoError.INVAL,
        IoError.BADF,
        IoError.IO,
    ]
    for i in range(len(io_codes)):
        var orig = io_codes[i]
        var wrapped = TlsError.from_io_error(orig)
        assert_true(wrapped.is_io_error())
        assert_false(wrapped.is_ok())
        guard case .some(unwrapped) = wrapped.as_io_error() else:
            raise Error("Expected Some(IoError) from TlsError.as_io_error()")
        assert_equal(unwrapped, orig)
        assert_equal(wrapped.to_io_error(), orig)

    assert_equal(TlsError.from_io_error(IoError.OK), TlsError.OK)
    assert_equal(TlsError.OK.to_io_error(), IoError.OK)


def test_tls_to_io_error_mapping() raises:
    assert_equal(TlsError.WANT_READ.to_io_error(), IoError.AGAIN)
    assert_equal(TlsError.WANT_WRITE.to_io_error(), IoError.AGAIN)
    assert_equal(TlsError.ZERO_RETURN.to_io_error(), IoError.EOF)

    assert_equal(TlsError.UNEXPECTED_EOF.to_io_error(), IoError.CONNABORTED)
    assert_equal(TlsError.POISONED.to_io_error(), IoError.CONNABORTED)

    assert_equal(TlsError.CERT_VERIFY_FAILED.to_io_error(), IoError.PERM)
    assert_equal(TlsError.HOSTNAME_MISMATCH.to_io_error(), IoError.PERM)
    assert_equal(TlsError.EXPIRED_CERT.to_io_error(), IoError.PERM)
    assert_equal(TlsError.UNKNOWN_CA.to_io_error(), IoError.PERM)
    assert_equal(TlsError.NO_PEER_CERT.to_io_error(), IoError.PERM)

    assert_equal(TlsError.INVALID_CONFIG.to_io_error(), IoError.INVAL)
    assert_equal(TlsError.INVALID_PEM.to_io_error(), IoError.INVAL)
    assert_equal(TlsError.KEY_MISMATCH.to_io_error(), IoError.INVAL)
    assert_equal(TlsError.NOT_SPLITTABLE.to_io_error(), IoError.INVAL)

    assert_equal(TlsError.CLOSED.to_io_error(), IoError.BADF)

    assert_equal(TlsError.HANDSHAKE_FAILED.to_io_error(), IoError.IO)
    assert_equal(TlsError.ALPN_MISMATCH.to_io_error(), IoError.IO)
    assert_equal(TlsError.SNI_UNRECOGNIZED.to_io_error(), IoError.IO)
    assert_equal(TlsError.SYSCALL.to_io_error(), IoError.IO)
    assert_equal(TlsError.OPENSSL_ERROR.to_io_error(), IoError.IO)
    assert_equal(TlsError.TRUST_STORE_EMPTY.to_io_error(), IoError.IO)
    assert_equal(TlsError.BACKEND_UNAVAILABLE.to_io_error(), IoError.IO)


def test_openssl_err_decoding_and_x509_verify_mapping() raises:
    var eof_err = (UInt64(ERR_LIB_SSL) << UInt64(ERR_LIB_OFFSET)) | UInt64(
        SSL_R_UNEXPECTED_EOF_WHILE_READING
    )
    assert_equal(err_get_lib(eof_err), ERR_LIB_SSL)
    assert_equal(err_get_reason(eof_err), SSL_R_UNEXPECTED_EOF_WHILE_READING)
    assert_true(is_unexpected_eof_ossl_err(eof_err))

    var other_err = (UInt64(ERR_LIB_X509) << UInt64(ERR_LIB_OFFSET)) | UInt64(
        SSL_R_UNEXPECTED_EOF_WHILE_READING
    )
    assert_false(is_unexpected_eof_ossl_err(other_err))

    assert_equal(map_x509_verify_error(X509_V_OK), TlsError.OK)
    assert_equal(
        map_x509_verify_error(X509_V_ERR_HOSTNAME_MISMATCH),
        TlsError.HOSTNAME_MISMATCH,
    )
    assert_equal(
        map_x509_verify_error(X509_V_ERR_IP_ADDRESS_MISMATCH),
        TlsError.HOSTNAME_MISMATCH,
    )
    assert_equal(
        map_x509_verify_error(X509_V_ERR_CERT_HAS_EXPIRED),
        TlsError.EXPIRED_CERT,
    )
    assert_equal(
        map_x509_verify_error(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY),
        TlsError.UNKNOWN_CA,
    )
    assert_equal(
        map_x509_verify_error(X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN),
        TlsError.UNKNOWN_CA,
    )
    assert_equal(map_x509_verify_error(999), TlsError.CERT_VERIFY_FAILED)


def _mock_empty_err() abi("C") -> c_ulong:
    return c_ulong(0)


def test_error_context_and_last_error() raises:
    assert_equal(drain_openssl_error_queue(_mock_empty_err), UInt64(0))

    var slot = TlsLastError()
    assert_equal(slot.tls_err, TlsError.OK)
    slot.set(
        TlsError.HOSTNAME_MISMATCH,
        ossl_err=UInt64(0x1400007B),
        verify_code=X509_V_ERR_HOSTNAME_MISMATCH,
    )
    var ctx = slot.context(
        op="handshake",
        ossl_reason=String("hostname mismatch"),
        detail=String("peer=example.com"),
    )
    var msg = String(ctx)
    assert_true("handshake(): TlsError(HOSTNAME_MISMATCH)" in msg)
    assert_true("ossl_err=0x1400007b" in msg)
    assert_true("verify_code=62" in msg)
    assert_true("hostname mismatch" in msg)
    assert_true("peer=example.com" in msg)
    assert_false("BEGIN PRIVATE KEY" in msg)

    slot.clear()
    assert_equal(slot.tls_err, TlsError.OK)
    assert_equal(slot.ossl_err, UInt64(0))
    assert_equal(slot.verify_code, Int32(0))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
