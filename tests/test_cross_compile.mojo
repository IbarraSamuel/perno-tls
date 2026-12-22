"""Cross-compilation verification for `perno-tls` targeting `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`."""

from std.collections import List
from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _run_checked(cmd: String) raises -> String:
    var marker = "__PERNO_TLS_CC_OK__"
    var full_cmd = String(t"{cmd} 2>&1 && echo {marker}")
    var out = run(full_cmd)
    if marker not in out:
        raise Error(String(t"command failed:\n  cmd: {cmd}\n  output:\n{out}"))
    return out


def _read_text(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def _verify_module_cross_compile(
    module_path: String, triple: String, emit: String = "llvm"
) raises:
    var sanitized = module_path.replace("/", "_").replace(".", "_")
    var ext = "s" if emit == "asm" else "ll"
    var out_path = String(t"/tmp/perno_tls_cc_{sanitized}_{triple}.{ext}")
    try:
        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit={emit} {module_path} -o {out_path}"
            )
        )
        assert_true(
            exists(out_path),
            String(t"missing {emit} output for {module_path} ({triple})"),
        )
        var content = _read_text(out_path)
        assert_true(
            content.byte_length() > 0,
            String(t"empty {emit} output for {module_path} ({triple})"),
        )
        if emit == "llvm":
            assert_true(
                triple in content,
                String(t"expected target triple {triple} in {out_path}"),
            )
    finally:
        _cleanup_file(out_path)


def _verify_linux_prelude_driver(triple: String) raises:
    var driver_path = String(t"/tmp/perno_tls_cross_driver_{triple}.mojo")
    var out_ll = String(t"/tmp/perno_tls_cross_driver_{triple}.ll")
    var driver_src = String(
        "from perno import SockAddr, TcpStream\n"
        "from perno_tls import (\n"
        "    PERNO_TLS_VERSION,\n"
        "    CertKeyPair,\n"
        "    ClosingMaybeTlsStream,\n"
        "    ClosingTlsListener,\n"
        "    ClosingTlsStream,\n"
        "    MaybeTlsStream,\n"
        "    RootCertStore,\n"
        "    TlsAcceptor,\n"
        "    TlsClientConfig,\n"
        "    TlsConfig,\n"
        "    TlsConnector,\n"
        "    TlsError,\n"
        "    TlsListener,\n"
        "    TlsProtocolPreset,\n"
        "    TlsServerConfig,\n"
        "    TlsStream,\n"
        "    TlsVersion,\n"
        ")\n"
        "from perno_tls.experimental import probe_openssl_version_info,"
        " TlsRuntimeStats\n"
        "from perno_tls.ffi.openssl3 import CRYPTO_SONAME, SSL_SONAME\n"
        "from perno_tls.spi import BioPair, OpenSsl3Backend, TlsSession\n"
        "\n"
        "def main() raises:\n"
        "    print(CRYPTO_SONAME, SSL_SONAME)\n"
        "    _ = PERNO_TLS_VERSION\n"
        "    _ = TlsError.OK\n"
        "    _ = TlsVersion.TLS_1_3\n"
        "    _ = TlsProtocolPreset.TLS_1_3_ONLY\n"
        "    var cfg = TlsConfig()\n"
        "    var stats = TlsRuntimeStats()\n"
        "    stats.record_handshake(False)\n"
        "    _ = cfg.bio_buf_size\n"
        "    _ = SockAddr.loopback(443)\n"
    )
    try:
        with open(driver_path, "w") as f:
            f.write(driver_src)

        _ = _run_checked(
            String(
                t"mojo build --Werror -I . --target-triple {triple}"
                t" --emit=llvm {driver_path} -o {out_ll}"
            )
        )
        assert_true(exists(out_ll))
        var ir = _read_text(out_ll)
        assert_true(triple in ir)
        assert_true(
            "libcrypto.so.3" in ir and "libssl.so.3" in ir,
            String(
                t"expected Linux OpenSSL 3 SONAMEs in cross-compiled IR for"
                t" {triple}"
            ),
        )
    finally:
        _cleanup_file(driver_path)
        _cleanup_file(out_ll)


def test_cross_compile_perno_tls_modules_linux() raises:
    var modules: List[String] = [
        "perno_tls/error.mojo",
        "perno_tls/ffi/openssl3.mojo",
        "perno_tls/stats.mojo",
        "perno_tls/backend/openssl3.mojo",
        "perno_tls/config.mojo",
        "perno_tls/certs.mojo",
        "perno_tls/tickets.mojo",
        "perno_tls/session_cache.mojo",
        "perno_tls/context.mojo",
        "perno_tls/session.mojo",
        "perno_tls/stream.mojo",
        "perno_tls/maybe_tls.mojo",
        "perno_tls/acceptor.mojo",
        "perno_tls/connector.mojo",
        "perno_tls/listener.mojo",
        "perno_tls/__init__.mojo",
    ]
    var triples: List[String] = [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ]
    for mod in modules:
        for triple in triples:
            _verify_module_cross_compile(mod, triple, "llvm")


def test_cross_compile_linux_prelude_and_sonames() raises:
    _verify_linux_prelude_driver("x86_64-unknown-linux-gnu")
    _verify_linux_prelude_driver("aarch64-unknown-linux-gnu")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
