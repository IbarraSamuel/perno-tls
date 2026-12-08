"""M1 ABI, SONAME loading, OSSL_LIB_CTX, BIO pair, ctrl opcodes, and error queue tests."""

from std.collections import Array
from std.ffi import CStringSpan, c_int, c_long, c_size_t
from std.memory import Pointer
from std.os import getenv
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from perno.core.traits import Send, Sync
from perno_tls import PERNO_TLS_VERSION
from perno_tls.backend import OpenSsl3Backend, TlsBackend
from perno_tls.error import TlsError
from perno_tls.ffi import (
    BIO_C_SHUTDOWN_WR,
    CRYPTO_SONAME,
    SSL_CTRL_GET_MAX_PROTO_VERSION,
    SSL_CTRL_GET_MIN_PROTO_VERSION,
    SSL_CTRL_MODE,
    SSL_CTRL_SET_MAX_PROTO_VERSION,
    SSL_CTRL_SET_MIN_PROTO_VERSION,
    SSL_CTRL_SET_SESS_CACHE_MODE,
    SSL_CTRL_SET_SESS_CACHE_SIZE,
    SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
    SSL_MODE_ENABLE_PARTIAL_WRITE,
    SSL_OP_NO_COMPRESSION,
    SSL_OP_NO_RENEGOTIATION,
    SSL_SESS_CACHE_OFF,
    SSL_SONAME,
    TLS1_2_VERSION,
    TLS1_3_VERSION,
    BytePtr,
    OpaqueOpt,
    OpenSslLib,
    resolve_openssl_library_path,
    ssl_ctx_ex_index_cached,
    ssl_ex_index_cached,
    verify_openssl_abi,
)


def test_abi_and_version() raises:
    assert_equal(PERNO_TLS_VERSION, "0.1.0")
    verify_openssl_abi()
    comptime assert conforms_to(OpenSsl3Backend, TlsBackend)
    comptime assert conforms_to(OpenSsl3Backend, Send)
    comptime assert conforms_to(OpenSsl3Backend, Sync)


def test_soname_resolution_and_major_version() raises:
    var crypto_path = resolve_openssl_library_path(CRYPTO_SONAME)
    var ssl_path = resolve_openssl_library_path(SSL_SONAME)
    assert_true(crypto_path.endswith(String(CRYPTO_SONAME)))
    assert_true(ssl_path.endswith(String(SSL_SONAME)))

    var conda_prefix = getenv("CONDA_PREFIX", "")
    if conda_prefix.byte_length() > 0:
        assert_true(crypto_path.startswith(conda_prefix + "/lib/"))
        assert_true(ssl_path.startswith(conda_prefix + "/lib/"))

    var lib = OpenSslLib()
    assert_equal(lib.version_major(), UInt32(3))
    _ = lib.libctx()
    assert_true(lib.ssl_ctx_ex_index() >= 0)
    assert_true(lib.ssl_ex_index() >= 0)
    assert_equal(ssl_ctx_ex_index_cached(), lib.ssl_ctx_ex_index())
    assert_equal(ssl_ex_index_cached(), lib.ssl_ex_index())

    # Second instance reuses process-wide ex-data indices and creates its own OSSL_LIB_CTX
    var lib2 = OpenSslLib()
    assert_equal(lib2.version_major(), UInt32(3))
    assert_equal(lib2.ssl_ctx_ex_index(), lib.ssl_ctx_ex_index())
    assert_equal(lib2.ssl_ex_index(), lib.ssl_ex_index())
    _ = lib2.libctx()


def test_bio_pair_nwrite_nread_wraparound() raises:
    var backend = OpenSsl3Backend()
    assert_equal(backend.backend_name(), "openssl3")
    assert_equal(backend.version_major(), UInt32(3))

    # Refcounted copy shares the OpenSslLib safely
    var backend2 = backend.copy()
    assert_equal(backend2.version_major(), UInt32(3))

    var pair = backend.create_bio_pair(64)
    var bio1 = pair[0]
    var bio2 = pair[1]

    # Write 48 bytes into bio1 via BIO_nwrite0 / BIO_nwrite
    var wopt: Optional[BytePtr] = None
    var wptr_p = Pointer(to=wopt).unsafe_origin_cast[MutUntrackedOrigin]()
    var avail = Int(backend.lib().bio_nwrite0(bio1, wptr_p))
    assert_true(avail >= 48)
    guard case .some(wptr) = wopt else:
        raise Error("BIO_nwrite0 returned null pointer")
    for i in range(48):
        wptr[unsafe_offset=i] = UInt8((i * 7 + 3) & 0xFF)
    var committed = Int(backend.lib().bio_nwrite(bio1, wptr_p, c_int(48)))
    assert_equal(committed, 48)
    assert_equal(backend.bio_ctrl_pending(bio2), 48)

    # Read 32 bytes from bio2 via BIO_nread0 / BIO_nread
    var ropt: Optional[BytePtr] = None
    var rptr_p = Pointer(to=ropt).unsafe_origin_cast[MutUntrackedOrigin]()
    var r_avail = Int(backend.lib().bio_nread0(bio2, rptr_p))
    assert_true(r_avail >= 32)
    guard case .some(rptr) = ropt else:
        raise Error("BIO_nread0 returned null pointer")
    for i in range(32):
        assert_equal(rptr[unsafe_offset=i], UInt8((i * 7 + 3) & 0xFF))
    var r_done = Int(backend.lib().bio_nread(bio2, rptr_p, c_int(32)))
    assert_equal(r_done, 32)
    assert_equal(backend.bio_ctrl_pending(bio2), 16)

    # Write 32 more bytes to force ring buffer wraparound (64-byte ring, 16 pending)
    var guarantee = backend.bio_ctrl_write_guarantee(bio1)
    assert_equal(guarantee, 48)
    var written_total = 0
    while written_total < 32:
        var chunk_avail = Int(backend.lib().bio_nwrite0(bio1, wptr_p))
        assert_true(chunk_avail > 0)
        guard case .some(cwptr) = wopt else:
            raise Error("BIO_nwrite0 returned null pointer")
        var to_write = min(32 - written_total, chunk_avail)
        for i in range(to_write):
            cwptr[unsafe_offset=i] = UInt8(0xA0 + written_total + i)
        var w_ret = Int(backend.lib().bio_nwrite(bio1, wptr_p, c_int(to_write)))
        assert_equal(w_ret, to_write)
        written_total += w_ret

    assert_equal(backend.bio_ctrl_pending(bio2), 48)

    # Drain all 48 bytes across wraparound boundary
    var read_total = 0
    var collected = List[UInt8](capacity=48)
    while backend.bio_ctrl_pending(bio2) > 0:
        var chunk = Int(backend.lib().bio_nread0(bio2, rptr_p))
        assert_true(chunk > 0)
        guard case .some(crptr) = ropt else:
            raise Error("BIO_nread0 returned null pointer")
        for i in range(chunk):
            collected.append(crptr[unsafe_offset=i])
        var c_ret = Int(backend.lib().bio_nread(bio2, rptr_p, c_int(chunk)))
        assert_equal(c_ret, chunk)
        read_total += c_ret
    assert_equal(read_total, 48)
    assert_equal(len(collected), 48)
    for i in range(16):
        assert_equal(collected[i], UInt8(((32 + i) * 7 + 3) & 0xFF))
    for i in range(32):
        assert_equal(collected[16 + i], UInt8(0xA0 + i))

    _ = backend.bio_shutdown_wr(bio1)
    backend.free_bio(bio1)
    backend.free_bio(bio2)


def test_ssl_ctx_ctrl_and_verify_time() raises:
    var backend = OpenSsl3Backend()
    ref lib = backend.lib()

    guard case .some(meth) = lib.tls_server_method() else:
        raise Error("TLS_server_method returned null")
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        raise Error("SSL_CTX_new_ex returned null")

    # Test SSL_CTX_ctrl opcodes (no C macros)
    assert_equal(
        lib.ssl_ctx_ctrl(
            ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, None
        ),
        c_long(1),
    )
    assert_equal(
        lib.ssl_ctx_ctrl(
            ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_3_VERSION, None
        ),
        c_long(1),
    )
    assert_equal(
        lib.ssl_ctx_ctrl(ctx, SSL_CTRL_GET_MIN_PROTO_VERSION, c_long(0), None),
        TLS1_2_VERSION,
    )
    assert_equal(
        lib.ssl_ctx_ctrl(ctx, SSL_CTRL_GET_MAX_PROTO_VERSION, c_long(0), None),
        TLS1_3_VERSION,
    )

    var mode_res = lib.ssl_ctx_ctrl(
        ctx,
        SSL_CTRL_MODE,
        SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
        None,
    )
    assert_true(
        (mode_res & SSL_MODE_ENABLE_PARTIAL_WRITE)
        == SSL_MODE_ENABLE_PARTIAL_WRITE
    )

    _ = lib.ssl_ctx_ctrl(
        ctx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, None
    )
    _ = lib.ssl_ctx_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_SIZE, c_long(64), None)

    var opts = lib.ssl_ctx_set_options(
        ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION
    )
    assert_true(
        (opts & (SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION))
        == (SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION)
    )

    # Test X509_VERIFY_PARAM_set_time on SSL_CTX param
    guard case .some(vparam) = lib.ssl_ctx_get0_param(ctx) else:
        lib.ssl_ctx_free(ctx)
        raise Error("SSL_CTX_get0_param returned null")
    backend.set_verify_time(vparam, Int64(1_700_000_000))

    lib.ssl_ctx_free(ctx)
    assert_equal(lib.drain_errors(), UInt64(0))


def test_sync_error_queue_draining() raises:
    var backend = OpenSsl3Backend()
    ref lib = backend.lib()

    guard case .some(meth) = lib.tls_client_method() else:
        raise Error("TLS_client_method returned null")
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        raise Error("SSL_CTX_new_ex returned null")

    # Trigger a real OpenSSL error on the thread-local error queue
    var bad_cipher = String("NONEXISTENT_PERNO_TLS_CIPHER_XYZ")
    var bad_cstr = CStringSpan[ImmUntrackedOrigin](
        unsafe_from_ptr=bad_cipher.as_c_string_span()
        .ptr()
        .unsafe_origin_cast[ImmUntrackedOrigin]()
    )
    var rc = lib.ssl_ctx_set_cipher_list(ctx, bad_cstr)
    _ = bad_cipher^
    assert_equal(rc, c_int(0))

    var first_err = backend.drain_errors()
    assert_true(first_err != UInt64(0))
    # Queue must now be completely drained
    assert_equal(lib.err_get_error(), 0)
    assert_equal(backend.drain_errors(), UInt64(0))

    var err_str = backend.error_string(first_err)
    assert_true(err_str.byte_length() > 0)

    var ctx_diag = backend.error_context(
        TlsError.INVALID_CONFIG,
        "set_cipher_list",
        ossl_err=first_err,
    )
    var formatted = String(ctx_diag)
    assert_true("set_cipher_list()" in formatted)
    assert_true("INVALID_CONFIG" in formatted)

    lib.ssl_ctx_free(ctx)


def test_x509_prewarm_and_store_sk_value() raises:
    var backend = OpenSsl3Backend()
    ref lib = backend.lib()

    comptime _TEST_CA_PEM: StaticString = """-----BEGIN CERTIFICATE-----
MIIBjjCCATOgAwIBAgICA+kwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSUGVybm8g
VGVzdCBSb290IENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowHTEb
MBkGA1UEAwwSUGVybm8gVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEmN/n03q/e50yAAvWdWwYmONPvS6PI3oQ8bmVwOUeMsjStcPJuU6TxYib
m5Tv7XOD5KVOBcXhVZmJW4pCigA9F6NjMGEwHQYDVR0OBBYEFLKWTilI2zCeh+4v
KC8cx97lOMCfMB8GA1UdIwQYMBaAFLKWTilI2zCeh+4vKC8cx97lOMCfMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMCA0kAMEYCIQC/
kiQpReUby/DLqaSns9ifE89VrJKd3xFSWMcJlRFrPgIhAJylSqV0p+7Nyvt4PiKI
ZJ8iOwDs6Tx+9gpBXO+dbBOJ
-----END CERTIFICATE-----
"""
    var pem_span = _TEST_CA_PEM.as_bytes()
    guard case .some(bio) = lib.bio_new_mem_buf(
        pem_span.unsafe_ptr()
        .unsafe_bitcast[NoneType]()
        .unsafe_origin_cast[ImmUntrackedOrigin](),
        c_int(len(pem_span)),
    ) else:
        raise Error("BIO_new_mem_buf failed")
    guard case .some(cert) = lib.pem_read_bio_x509(bio, None, None, None) else:
        _ = lib.bio_free(bio)
        raise Error("PEM_read_bio_X509 failed")
    _ = lib.bio_free(bio)

    backend.prewarm_x509(cert)
    assert_true(lib.x509_subject_name_hash(cert) != 0)
    assert_true(lib.x509_issuer_name_hash(cert) != 0)

    guard case .some(meth) = lib.tls_client_method() else:
        lib.x509_free(cert)
        raise Error("TLS_client_method returned null")
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        lib.x509_free(cert)
        raise Error("SSL_CTX_new_ex returned null")
    guard case .some(store) = lib.ssl_ctx_get_cert_store(ctx) else:
        lib.ssl_ctx_free(ctx)
        lib.x509_free(cert)
        raise Error("SSL_CTX_get_cert_store returned null")
    assert_equal(lib.x509_store_add_cert(store, cert), c_int(1))

    guard case .some(objs) = lib.x509_store_get0_objects(store) else:
        lib.ssl_ctx_free(ctx)
        lib.x509_free(cert)
        raise Error("X509_STORE_get0_objects returned null")
    assert_equal(lib.openssl_sk_num(objs), c_int(1))
    guard case .some(obj) = lib.openssl_sk_value(objs, c_int(0)) else:
        lib.ssl_ctx_free(ctx)
        lib.x509_free(cert)
        raise Error("OPENSSL_sk_value returned null")
    guard case .some(x_ptr) = lib.x509_object_get0_x509(obj) else:
        lib.ssl_ctx_free(ctx)
        lib.x509_free(cert)
        raise Error("X509_OBJECT_get0_X509 returned null")
    lib.prewarm_x509(x_ptr)

    lib.ssl_ctx_free(ctx)
    lib.x509_free(cert)
    assert_equal(lib.drain_errors(), UInt64(0))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
