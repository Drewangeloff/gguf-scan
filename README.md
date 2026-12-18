# gguf-scan

Minimal pure C11 utility using `ggml`'s `gguf.h` C API to inspect `.gguf` model files for trojan horses without loading tensor weights into memory (`no_alloc = true`).

## What It Checks

- **Trailing payloads past final tensor** — compares file size against `gguf_get_data_offset` + aligned end of tensor data to catch appended binaries/archives (e.g. RATs appended past the last tensor) and classifies common magic signatures (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, `GZIP`, `ZSTD`, `#!` scripts, Python pickle).
- **Dead-space & alignment-padding smuggling** — flags abnormal `general.alignment` (> 4096 bytes) and scans inter-tensor and final alignment padding gaps for non-zero bytes.
- **Chat template SSTI & inference-time droppers** — scans string metadata for Jinja2/Python RCE primitives (`__class__`, `__subclasses__`, `__globals__`, `__builtins__`, `__import__`, `__mro__`, `os.system`, `subprocess`, `popen`), stealth obfuscation (ANSI `ESC`, Unicode bidi overrides, Unicode tag smuggling `U+E0000–U+E007F`), and `chat_template` keys specifically for filter bypasses (`|attr(`, `\x5f\x5f`, `cycler`, `joiner`, `lipsum`) and command-dropper patterns (`powershell`, `cmd.exe`, `invoke-expression`, `iex`, `curl`, `wget`, `bash`, `/bin/sh`, `chmod +x`, `base64 -d`, `http(s)://`, etc.).
- **Embedded metadata blobs & oversized tokens** — checks all non-string metadata arrays for executable/archive magic headers, flags oversized non-vocabulary strings/arrays (> 64 KiB), and flags oversized individual vocabulary tokens (> 4 KiB).
- **Structural integrity** — flags malformed/unparseable GGUF files and truncated tensor data.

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
- `2` — usage or I/O error

## Known Limitation

`gguf.h`'s `gguf_get_val_str()` returns a NUL-terminated C string without exposing the serialized byte length, so content hidden after an embedded `\0` byte inside a GGUF string value is not visible through the public `gguf.h` API alone.
