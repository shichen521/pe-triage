# pe-triage

Static PE triage in one dependency-free Node script: section entropy, RWX sections, import-category heuristics, entry-point anomaly and TLS callbacks — no execution, no unpacking.

用来快速判断一个陌生 exe/dll「值不值得深入逆」。纯静态解析，零依赖（Node ≥ 18）。

## Usage

```bash
node pe-triage.mjs <file> [--json]
```

Text mode prints a one-line summary, per-section entropy and each finding:

```
C:\Windows\System32\cmd.exe  339968 bytes  machine=0x8664  64bit=true  sections=8  imports=286
sections: .text(h=6.3) .rdata(h=4.92) ... .reloc(h=1.11)
FINDING {"kind":"sensitive_import","category":"debugger","apis":["IsDebuggerPresent", ...]}
```

`--json` returns the full structure (`findings`, `sensitiveImports`, per-section data) for pipelines.

Exit codes: `0` parsed (findings may exist), `1` not a PE / unreadable.

## What it flags

| Finding | Meaning |
|---|---|
| `rwx_section` | section is readable + writable + executable |
| `high_entropy_section` | section entropy ≥ 7.2 bits/byte (packed/encrypted data) |
| `entry_outside_text` | non-zero entry point outside `.text` |
| `tls_callbacks` | TLS callback directory present |
| `sensitive_import` | imported API belongs to debugger / injection / dynamic-resolution / execution / persistence / anti-VM groups |

## Limits

- Heuristics only: system binaries routinely import `IsDebuggerPresent`, `RegSetValueExW`, etc. A hit means "look closer", not "malicious".
- No unpacking, emulation or execution; ordinal and delay-load imports are skipped; TLS callbacks are detected but not parsed.
- See [docs/PE静态分诊.md](docs/PE静态分诊.md) (Chinese) for the methodology, a real-binary results table and pitfalls.

## Examples

`examples/` holds the JSON output for six unmodified Windows system binaries (cmd.exe, notepad.exe, notepad 32-bit, svchost.exe, powershell.exe, ntdll.dll). Re-generate with:

```bash
node pe-triage.mjs C:\Windows\System32\cmd.exe --json > examples/cmd.exe.json
```

## Related

- [`@wonzt/pe-info`](https://www.npmjs.com/package/@wonzt/pe-info) — the header/entropy parser this extends.

## License

MIT
