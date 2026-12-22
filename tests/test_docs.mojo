"""CI doc-snippet & example compiler (pure Mojo).

Extracts every fenced `mojo` code block across `README.md` and `docs/*.md`, plus
every standalone program in `examples/*.mojo`, and verifies:
  - Normal fenced `mojo` blocks compile cleanly via `mojo build --Werror`.
  - Blocks preceded by `<!-- doc-test: compile-fail -->` fail to compile cleanly.
  - Blocks preceded by `<!-- doc-test: fragment -->` are counted as syntax fragments.
  - Every `examples/*.mojo` program compiles cleanly via `mojo build --Werror`.
"""

from std.os import listdir, remove
from std.os.path import exists
from std.subprocess import run
from std.testing import assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _compile_file(
    label: String,
    src_path: String,
    out_bin: String,
    expect_fail: Bool,
) raises:
    var marker = "__PERNO_TLS_DOC_EXIT__:"
    try:
        var cmd = String(
            t"mojo build --Werror -O1 -I . {src_path} -o {out_bin}"
            t" 2>&1; echo \"{marker}$?\""
        )
        var output = run(cmd)
        var parts = output.split(marker)
        assert_true(
            len(parts) >= 2,
            String(t"missing exit marker for {label}: {output}"),
        )
        var code_str = String(parts[len(parts) - 1]).strip()
        if expect_fail:
            assert_true(
                code_str != "0",
                String(
                    t"expected compile-fail for {label}, but build succeeded"
                ),
            )
            assert_true(
                not exists(out_bin),
                String(t"compile-fail {label} produced binary"),
            )
        else:
            assert_true(
                code_str == "0",
                String(
                    t"snippet/example failed to compile ({label},"
                    t" exit {code_str}):\n{output}"
                ),
            )
    finally:
        _cleanup_file(out_bin)


def _compile_doc_block(
    doc_path: String,
    block_idx: Int,
    code: String,
    expect_fail: Bool,
) raises:
    var src_path = String(t"/tmp/perno_tls_doc_{block_idx}.mojo")
    var out_bin = String(t"/tmp/perno_tls_doc_{block_idx}_bin")
    var label = String(t"{doc_path} block #{block_idx}")
    try:
        with open(src_path, "w") as f:
            f.write(code)
        _compile_file(label, src_path, out_bin, expect_fail)
    finally:
        _cleanup_file(src_path)


def main() raises:
    var md_files = List[String]()
    md_files.append(String("README.md"))
    var entries = listdir("docs")
    for entry in entries:
        if entry.endswith(".md"):
            md_files.append(String("docs/", entry))

    assert_true(
        len(md_files) >= 9,
        String(
            t"expected README.md + at least 8 docs/*.md files, got"
            t" {len(md_files)}"
        ),
    )

    var compiled_ok = 0
    var compile_fail_ok = 0
    var fragments = 0
    var block_idx = 0

    for doc_path in md_files:
        var content: String
        with open(doc_path, "r") as f:
            content = f.read()

        var lines = content.splitlines()
        var in_mojo = False
        var is_fragment = False
        var is_compile_fail = False
        var pending_fragment = False
        var pending_compile_fail = False
        var buf = String("")

        for raw_line in lines:
            var line = String(raw_line)
            var trimmed = String(line.strip())
            if not in_mojo:
                if trimmed == "<!-- doc-test: fragment -->":
                    pending_fragment = True
                    continue
                if trimmed == "<!-- doc-test: compile-fail -->":
                    pending_compile_fail = True
                    continue
                if trimmed == "```mojo":
                    in_mojo = True
                    is_fragment = pending_fragment
                    is_compile_fail = pending_compile_fail
                    pending_fragment = False
                    pending_compile_fail = False
                    buf = String("")
                else:
                    if trimmed.byte_length() > 0:
                        pending_fragment = False
                        pending_compile_fail = False
            else:
                if trimmed == "```":
                    in_mojo = False
                    block_idx += 1
                    if is_fragment:
                        fragments += 1
                    elif is_compile_fail:
                        _compile_doc_block(doc_path, block_idx, buf, True)
                        compile_fail_ok += 1
                    else:
                        _compile_doc_block(doc_path, block_idx, buf, False)
                        compiled_ok += 1
                else:
                    buf += line
                    buf += "\n"

        assert_true(
            not in_mojo,
            String(t"unclosed ```mojo fence in {doc_path}"),
        )

    var example_files = List[String]()
    var ex_entries = listdir("examples")
    for entry in ex_entries:
        if entry.endswith(".mojo") and not entry.startswith("_"):
            example_files.append(String("examples/", entry))

    var examples_ok = 0
    var ex_idx = 0
    for ex_path in example_files:
        ex_idx += 1
        var out_bin = String(t"/tmp/perno_tls_example_{ex_idx}_bin")
        _compile_file(ex_path, ex_path, out_bin, False)
        examples_ok += 1

    assert_true(
        compiled_ok >= 12,
        String(t"expected >= 12 compiled doc blocks, got {compiled_ok}"),
    )
    assert_true(
        compile_fail_ok >= 4,
        String(t"expected >= 4 compile-fail doc blocks, got {compile_fail_ok}"),
    )
    assert_true(
        examples_ok >= 6,
        String(t"expected >= 6 compiled examples, got {examples_ok}"),
    )
    print(
        "test_docs OK: md=",
        len(md_files),
        "compiled=",
        compiled_ok,
        "compile_fail=",
        compile_fail_ok,
        "fragments=",
        fragments,
        "examples=",
        examples_ok,
    )
