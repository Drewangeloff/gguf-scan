# gguf-scan

Minimal pure C11 utility using `ggml`'s `gguf.h` C API to inspect `.gguf` model files for trojan horses without loading tensor weights into memory (`no_alloc = true`), with zero manual heap allocations (`malloc` is not used) and zero dependencies beyond `libggml-base`.

## What It Checks

- **Trailing payloads past final tensor** — compares file size against `gguf_get_data_offset` + aligned end of tensor data to catch appended binaries/archives (e.g. RATs appended past the last tensor), skips leading zero padding to locate the payload start, and scans for magic signatures (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, `GZIP`, `ZSTD`, `#!` scripts, Python pickle).
- **Complete dead-space & alignment-padding auditing** — flags abnormal `general.alignment` (> 4096 bytes) and scans **all three** padding zones for non-zero bytes: header-to-data padding, inter-tensor padding, and final tensor padding.
- **Embedded NUL-byte smuggling** — walks serialized GGUF v2/v3 metadata lengths on disk to catch embedded `\0` bytes in string values and string arrays (which `gguf_get_val_str()` truncates as C strings), checks raw unmodified bytes for binary magic signatures, and scans the hidden tail text after `\0`.
- **SHA-256 template pinning (`--hash` / `--pin`)** — computes streaming FIPS 180-4 SHA-256 digests directly over the exact on-disk bytes of every `*chat_template*` and `*prompt_prefix*` value. Pinning known-good upstream template hashes defeats "Plant First, Arm Later" template swaps even if the malicious template uses zero suspicious keywords or arbitrary obfuscation.
- **Jinja expression & prompt-hijack auditing** —
  - Parses `{{ ... }}` and `{% ... %}` tags to catch Jinja template-loading statements (`{% include %}`, `{% extends %}`, `{% import %}`, `{% from ... import %}`), generic Python dunder attribute/index access (`.__...`, `['__...']`), obfuscated hex/octal/ASCII-unicode escapes inside Jinja string literals (`\x..`, `\u00..`, `\137`), and dangerous Jinja filters (`|attr`, `|format`, `|xmlattr`).
  - Scans non-vocabulary strings for RCE primitives (`__class__`, `__subclasses__`, `__globals__`, `__builtins__`, `__import__`, `__mro__`, `__init__`, `__base__`, `__getattribute__`, `__dict__`, `os.system`, `subprocess`, `child_process`, `popen(`, `self._TemplateReference`, `request.application`, `config.from_object`) and stealth obfuscation (ANSI `ESC`, zero-width space `U+200B`, Unicode bidi overrides, Unicode tag smuggling `U+E0000–U+E007F`).
  - Runs word/call-bounded command-dropper / LOLBin checks (`powershell`, `pwsh`, `iex`, `iwr`, `invoke-expression`, `invoke-webrequest`, `invoke-restmethod`, `downloadstring`, `downloadfile`, `start-process`, `encodedcommand`, `cmd.exe`, `curl`, `wget`, `bash`, `zsh`, `/bin/sh`, `sh -c`, `chmod`, `osascript`, `mshta`, `certutil`, `bitsadmin`, `rundll32`, `regsvr32`, `wscript`, `cscript`, `/dev/tcp/`, `nc -e`, `base64 -d/--decode`, `frombase64string`, `b64decode`, `eval(`, `exec(`, `python/python3 -c`, `node/perl/ruby -e`, `http(s)://`) on `*chat_template*` and `*prompt_prefix*` keys (including `adapter.lora.prompt_prefix`).
- **Embedded metadata blobs & oversized fields** — scans the full extent of all non-string metadata arrays (including standard `tokenizer.ggml.*` arrays) for 6-byte verified binary magic headers, flags oversized non-vocabulary strings, cumulative string arrays, and binary/numeric arrays (> 64 KiB), and flags oversized individual vocabulary tokens (> 4 KiB) while exempting standard large tokenizer structures (`tokens`, `merges`, `scores`, `token_type`, `precompiled_charsmap`, `rwkv.world`, `huggingface.json`) from size false positives.
- **Structural integrity & parser OOM protection** — caps metadata reads at 64 MiB via `gguf_init_from_callback()` so hostile files cannot trigger multi-hundred-MB parser allocations before inspection, flags malformed/unparseable GGUF files and truncated tensor data, and rejects non-regular files (e.g. directories) with an I/O error.

## Build, Test & Fuzz

Requires `ggml` (`gguf.h` and `libggml-base`).

```sh
# macOS (Homebrew)
brew install ggml
make
make test
make fuzz

# Custom ggml installation prefix
make GGML_PREFIX=/path/to/ggml
make test GGML_PREFIX=/path/to/ggml
make fuzz GGML_PREFIX=/path/to/ggml
```

If linking against a static `libggml-base.a`, pass `LDLIBS="-lggml-base -lc++ -lm -lpthread"` (macOS) or `LDLIBS="-lggml-base -lstdc++ -lm -lpthread"` (Linux).

## Usage

```sh
# Basic scan
./gguf_scan model.gguf [other.gguf ...]

# Print SHA-256 digests of chat_template / prompt_prefix keys
./gguf_scan --hash model.gguf

# Enforce known-good template SHA-256 pin(s) (repeatable; every template present must match)
./gguf_scan --pin <64-hex-sha256> model.gguf

# Machine-readable RFC 8259 JSON array output (includes status, alerts, and template hashes)
./gguf_scan --json model.gguf [other.gguf ...]
```

Exit codes (when scanning multiple files, `2` takes precedence over `1`):
- `0` — clean (no alerts)
- `1` — one or more alerts or malformed GGUF
- `2` — usage or I/O error (e.g. missing file, directory, or invalid `--pin` hash)

## Scope & Limitations

`gguf-scan` is a static file-structure and metadata/template inspector:
- It cannot detect behavioral or trigger-word backdoors trained purely into the neural network's tensor weights.
- Without `--pin`, static pattern and Jinja tag matching catches known SSTI gadgets and command droppers, but is not a replacement for running templates inside a hardened Jinja2 sandbox against arbitrary string-construction obfuscation.
