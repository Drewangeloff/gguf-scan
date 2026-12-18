# gguf-scan

Minimal pure C11 utility using `ggml`'s `gguf.h` C API to inspect `.gguf` model files for trojan horses without loading tensor weights into memory (`no_alloc = true`).

## What It Checks

- **Trailing payloads past final tensor** — compares file size against `gguf_get_data_offset` + aligned end of tensor data to catch appended binaries/archives (e.g. RATs appended past the last tensor) and scans for magic signatures (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, `GZIP`, `ZSTD`, `#!` scripts, Python pickle).
- **Complete dead-space & alignment-padding auditing** — flags abnormal `general.alignment` (> 4096 bytes) and scans **all three** padding zones for non-zero bytes: header-to-data padding, inter-tensor padding, and final tensor padding.
- **Embedded NUL-byte smuggling** — walks serialized GGUF v2/v3 metadata lengths on disk to catch embedded `\0` bytes in string values and string arrays (which `gguf_get_val_str()` truncates as C strings) and scans the hidden tail bytes after `\0`.
- **Chat template SSTI & inference-time droppers** — scans non-vocabulary string metadata for Jinja2/Python RCE primitives (`__class__`, `__subclasses__`, `__globals__`, `__builtins__`, `__import__`, `__mro__`, `__init__`, `__base__`, `__getattribute__`, `__dict__`, `os.system`, `subprocess`, `popen(`, `self._TemplateReference`, `request.application`, `config.from_object`), stealth obfuscation (ANSI `ESC`, Unicode bidi overrides, Unicode tag smuggling `U+E0000–U+E007F`), and `chat_template` keys specifically for filter/escape bypasses (`attr(`, `\x5f\x5f`, `\u005f`, `\137`, `chr(95)`, `cycler`, `joiner`, `lipsum`) and command-dropper patterns (`powershell`, `pwsh`, `cmd.exe`, `invoke-expression`, `iex`, `curl`, `wget`, `bash`, `/bin/sh`, `sh -c`, `osascript`, `mshta`, `certutil`, `chmod +x`, `/dev/tcp/`, `nc -e`, `base64 -d/--decode`, `frombase64string`, `b64decode`, `eval(`, `exec(`, `python/python3 -c`, `http(s)://`) with word/call boundary matching to avoid false positives on ordinary prose.
- **Embedded metadata blobs & oversized fields** — scans all non-string metadata arrays (including offset-shifted payloads inside the buffer) for binary magic signatures, flags oversized non-vocabulary strings, string arrays (cumulative bytes), and binary/numeric arrays (> 64 KiB), and flags oversized individual vocabulary tokens (> 4 KiB).
- **Structural integrity** — flags malformed/unparseable GGUF files, truncated tensor data, and rejects non-regular files (e.g. directories) with an I/O error.

## Build & Test

Requires `ggml` (`gguf.h` and `libggml-base`).

```sh
# macOS (Homebrew)
brew install ggml
make
make test

# Custom ggml installation prefix
make GGML_PREFIX=/path/to/ggml
make test GGML_PREFIX=/path/to/ggml
```

If linking against a static `libggml-base.a`, pass `LDLIBS="-lggml-base -lc++ -lm -lpthread"` (macOS) or `LDLIBS="-lggml-base -lstdc++ -lm -lpthread"` (Linux).

## Usage

```sh
./gguf_scan model.gguf [other.gguf ...]
```

Exit codes:
- `0` — clean (no alerts)
- `1` — one or more alerts or malformed GGUF
- `2` — usage or I/O error (e.g. missing file or directory)

## Scope & Limitations

`gguf-scan` inspects file structure, dead space, and metadata/templates. Like any static file inspector, it cannot detect behavioral or trigger-word backdoors trained purely into the neural network's tensor weights.
