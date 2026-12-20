## Summary

<!-- Describe what this PR changes and why. Link any related issue(s). -->

## Verification Checklist

See [CONTRIBUTING.md](https://github.com/IbarraSamuel/perno-tls/blob/main/CONTRIBUTING.md) for full details and sanitizer commands.

- [ ] `pixi run --frozen test-docs` passes (`README.md`, `docs/*.md`, `examples/*.mojo` under `--Werror`)
- [ ] `pixi run --frozen test-prelude` passes (Tier-1 prelude `<= 45` symbols, zero SPI leaks)
- [ ] `pixi run --frozen test` passes (unit, stream, split, `MaybeTlsStream`, DST, OpenSSL interop, `alloc_spy == 0`, lifecycle)
- [ ] `pixi run --frozen format` produces no diff (`git diff --exit-code`)
- [ ] New or changed public APIs are documented and follow `perno` / `perno.spi` / `perno.bytes` facade hygiene
- [ ] Commits are signed off (`git commit -s`) and prefixed with `[perno-tls]`
