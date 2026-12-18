# gguf-scan

Minimal pure C11 utility using `ggml`'s `gguf.h` C API to inspect `.gguf` model files for trojan horses without loading tensor weights into memory (`no_alloc = true`).

## What It Checks

- **Trailing payloads past final tensor** — compares file size against `gguf_get_data_offset` + aligned end of tensor data to catch appended binaries/archives (e.g. RATs appended past the last tensor), skips leading zero padding to locate the payload start, and scans for magic signatures (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, `GZIP`, `ZSTD`, `#!` scripts, Python pickle).
- **Complete dead-space & alignment-padding auditing** — flags abnormal `general.alignment` (> 4096 bytes) and scans **all three** padding zones for non-zero bytes: header-to-data padding, inter-tensor padding, and final tensor padding.
- **Embedded NUL-byte smuggling** — walks serialized GGUF v2/v3 metadata lengths on disk to catch embedded `\0` bytes in string values and string arrays (which `gguf_get_val_str()` truncates as C strings), checks raw unmodified bytes for binary magic signatures, and scans the hidden tail text after `\0`.
- **Chat template, LoRA prefix & Jinja SSTI inspection** — scans non-vocabulary string metadata for Jinja2/Python/Node RCE primitives (`__class__`, `__subclasses__`, `__globals__`, `__builtins__`, `__import__`, `__mro__`, `__init__`, `__base__`, `__getattribute__`, `__dict__`, `os.system`, `subprocess`, `child_process`, `popen(`, `self._TemplateReference`, `request.application`, `config.from_object`) and stealth obfuscation (ANSI `ESC`, zero-width space `U+200B`, Unicode bidi overrides, Unicode tag smuggling `U+E0000–U+E007F`). Runs Jinja bypass checks (`attr(`, `getattr(`, `\x5f\x5f`, `\u005f`, `\137`, `chr(95)`, `cycler`, `joiner`, `lipsum`) on any prompt template or string containing `{{`/`{%`, and runs word/call-bounded command-dropper / LOLBin checks (`powershell`, `pwsh`, `iex`, `iwr`, `invoke-expression`, `invoke-webrequest`, `invoke-restmethod`, `downloadstring`, `downloadfile`, `start-process`, `encodedcommand`, `cmd.exe`, `curl`, `wget`, `bash`, `zsh`, `/bin/sh`, `sh -c`, `chmod`, `osascript`, `mshta`, `certutil`, `bitsadmin`, `rundll32`, `regsvr32`, `wscript`, `cscript`, `/dev/tcp/`, `nc -e`, `base64 -d/--decode`, `frombase64string`, `b64decode`, `eval(`, `exec(`, `python/python3 -c`, `node/perl/ruby -e`, `http(s)://`) on `*chat_template*` and `*prompt_prefix*` keys (including `adapter.lora.prompt_prefix`).
- **Embedded metadata blobs & oversized fields** — scans the full extent of all non-string metadata arrays (including standard `tokenizer.ggml.*` arrays) for 6-byte verified binary magic headers, flags oversized non-vocabulary strings, cumulative string arrays, and binary/numeric arrays (> 64 KiB), and flags oversized individual vocabulary tokens (> 4 KiB) while exempting standard large tokenizer structures (`tokens`, `merges`, `scores`, `token_type`, `precompiled_charsmap`, `rwkv.world`, `huggingface.json`) from size false positives.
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

Exit codes (when scanning multiple files, `2` takes precedence over `1`):
- `0` — clean (no alerts)
- `1` — one or more alerts or malformed GGUF
- `2` — usage or I/O error (e.g. missing file or directory)

## Scope & Limitations

`gguf-scan` is a static file-structure and metadata/template inspector:
- It cannot detect behavioral or trigger-word backdoors trained purely into the neural network's tensor weights.
- Static pattern matching on Jinja2 templates catches known SSTI gadgets and command droppers, but is not a replacement for running templates inside a hardened Jinja2 sandbox (arbitrary Turing-complete string-construction obfuscation can evade static keyword matching).
