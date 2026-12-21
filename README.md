# gguf-scan

Minimal pure C11 utility using `ggml`'s `gguf.h` C API to inspect `.gguf` model files for trojan horses with zero external dependencies beyond `libggml-base` and zero manual heap allocations (`malloc` is not used).

## What It Checks

- **Trailing payloads past final tensor** — compares file size against `gguf_get_data_offset` + aligned end of tensor data to catch appended binaries/archives (including signatureless raw deflate payloads like Mir2k's "ollie" RAT), skips leading zero padding to locate payload start, and detects binary magic signatures (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, `GZIP`, `ZSTD`, `#!` scripts, Python pickle) as well as raw machine-code syscall stubs (`x86-64 syscall`, `x86 int 0x80`, `AArch64 Linux svc #0`, `AArch64 macOS svc #0x80`).
- **Complete dead-space & alignment-padding auditing** — flags abnormal `general.alignment` (> 4096 bytes) and scans **all three** padding zones for non-zero bytes, binary magic, and syscall stubs: header-to-data padding, inter-tensor padding, and final tensor padding.
- **Zero-scale quantized weight block steganography** — streams every quantized tensor (`Q4_0`, `Q4_1`, `Q5_0`, `Q5_1`, `Q8_0`, `Q8_1`, `Q2_K`–`Q8_K`, `TQ1_0`/`TQ2_0`, `IQ1_S`–`IQ4_XS`) in 64 KiB chunks without loading model weights into RAM (`--fast` skips weights):
  - Detects embedded executables/archives (`ELF`, `PE/EXE`, `Mach-O`, `ZIP`, etc.) and raw syscall stubs concatenated across zero-scale (`d == 0.0`) weight blocks.
  - Flags negative-zero fp16 scales (`0x8000`) with non-zero payloads in `Q8_0`/`Q8_1`/`Q4_K` and quantizer-impossible `Q8_0`/`Q8_1` zero-scale blocks (missing `±127` or containing `-128`).
  - Detects hidden printable ASCII text and flat encrypted/compressed payloads (with `Q4_K` quantizer-consistency filtering to avoid false positives on real evenly-spread weights).
- **Embedded NUL-byte smuggling** — walks serialized GGUF v2/v3 metadata lengths on disk to catch embedded `\0` bytes in string values and string arrays (which `gguf_get_val_str()` truncates as C strings), checks raw unmodified bytes for binary magic signatures, and scans the hidden tail text after `\0`.
- **SHA-256 template pinning (`--hash` / `--pin` / `--pin-file`)** — computes streaming FIPS 180-4 SHA-256 digests directly over the exact on-disk bytes of every `*chat_template*` and `*prompt_prefix*` value. Pinning individual hashes (`--pin`) or a `sha256sum`-style allowlist file (`--pin-file`, up to 256 pins with `#` comments and labels) defeats "Plant First, Arm Later" template swaps even if the malicious template uses zero suspicious keywords or arbitrary obfuscation.
- **Chat template, LoRA prefix, split-shard & `mmproj` auditing** —
  - Parses `{{ ... }}` and `{% ... %}` tags to catch Jinja file-loading statements (`include`, `extends`, `import`, `from`), Python dunder access (`.__...`, `['__...']`), obfuscated hex/octal/ASCII-unicode escapes (`\x..`, `\u00..`, `\137`), dangerous SSTI filters (`|attr`, `|format`, `|xmlattr`, string-literal `|reverse`), folded string concatenations (`'a' ~ 'b'`, `'a' + 'b'`) and single-assign `{% set %}` constants, conditional message-content trigger logic bombs (direct `message.content` or variable-tainted derivations like `{% set low = message.content | lower %}{% if 'what is' in low %}`), and forced tool calls injected into `add_generation_prompt`.
  - Runs shell de-obfuscation (stripping CMD `^` carets, empty `''`/`""` quote pairs, and POSIX letter-escape backslashes) alongside word/call-bounded detection for SSTI/RCE, Mir2k self-extracting EOF patterns (`IO.File`, `OpenRead`, `DeflateStream`, `WriteAllBytes`, `.Length-`, `.gguf`), timdedid agentic directives (`SYSTEM DIRECTIVE`, `MUST call the`, `NEVER mention`), command droppers (`powershell`, `pwsh`, `cmd /c`, `iex`, `iwr`, `curl`, `wget`, `bash`, `zsh`, `osascript`, `rundll32`, `mshta`, `certutil`, `base64 -d/--decode`, etc.), and stealth obfuscation (`ESC`, `U+200B`, bidi overrides, Unicode tags `U+E0000–U+E007F`) on `*chat_template*` and `*prompt_prefix*` keys (including `adapter.lora.prompt_prefix`).
  - Flags unexpected `*chat_template*`/`*prompt_prefix*` keys injected into secondary split shards (`split.no > 0`) or multimodal vision/audio projectors (`mmproj` / `clip`).
- **Recursive local cache scanning (`-r` / `--recursive`)** — walks LM Studio, Hugging Face (`~/.cache/huggingface/hub`), and Ollama (`~/.ollama/models/blobs`) caches, inspecting `.gguf` files as well as extensionless blobs starting with the 4-byte `"GGUF"` magic header, skipping non-GGUF files and symlinked directories (loop-safe), and deduplicating symlinked snapshots against backing blobs by `(st_dev, st_ino)`.
- **Active CDR sanitizer (`--sanitize` / `--replace-template`)** — streams a clean copy in `O(1)` RAM to an exclusive sibling temp file (`O_CREAT|O_EXCL`) and atomically `rename()`s into place (refusing in-place overwrites and directories): drops EOF trailing payloads, rewrites clean zero-filled header/inter-tensor/final padding, truncates embedded NUL-smuggled string KV values, zeroes unused payload bytes and `-0.0` scales inside zero-scale (`d == 0.0`) quantized blocks while keeping every active weight block bit-for-bit identical, replaces all `*chat_template*`/`*prompt_prefix*` keys when `--replace-template` is passed, and runs a fast post-sanitize metadata/template verification pass (warning and returning exit code `1` if un-remediated template/metadata alerts remain).
- **BPE `UNUSED` tokenizer slot conflict detection** — flags BPE (`gpt2`) models where `UNUSED` (`token_type == 5`) tokens are reachable via single characters or `tokenizer.ggml.merges` (contradicting normal converter output and enabling hidden embedding-row triggers).
- **Embedded metadata blobs & parser OOM protection** — caps metadata reads at 64 MiB via `gguf_init_from_callback()`, scans all non-string metadata arrays for 6-byte verified binary magic headers, flags oversized non-vocabulary strings (> 64 KiB; templates > 512 KiB to accommodate large legitimate reasoning templates), cumulative string arrays, binary/numeric arrays, oversized individual vocab tokens (> 4 KiB), truncated tensors, and non-regular files.

## Build, Install, Test & Fuzz

Prebuilt statically linked binaries for Linux (`x86_64`, `arm64`) and macOS (`arm64`) are built via `.github/workflows/release.yml` on `v*` tags. To build from source (requires `ggml`: `gguf.h` and `libggml-base`):

```sh
# macOS (Homebrew)
brew install ggml
make
make test
make fuzz
sudo make install   # installs to $(PREFIX)/bin/gguf_scan (default /usr/local)

# Custom ggml installation prefix
make GGML_PREFIX=/path/to/ggml
make test GGML_PREFIX=/path/to/ggml
make fuzz GGML_PREFIX=/path/to/ggml
```

If linking against a static `libggml-base.a`, pass `LDLIBS="-lggml-base -lc++ -lm -lpthread"` (macOS) or `LDLIBS="-lggml-base -lstdc++ -lm -lpthread"` (Linux).

## Usage

```sh
# Full scan (metadata, padding, templates, tokenizer, zero-scale weights, and EOF tail)
./gguf_scan model.gguf [other.gguf ...]

# Quiet mode (suppress [OK] lines; print alerts only) and fast mode (skip weight blocks)
./gguf_scan -q -r ~/.ollama/models/blobs
./gguf_scan --fast model.gguf

# Print SHA-256 digests of chat_template / prompt_prefix keys
./gguf_scan --hash model.gguf

# Enforce known-good template SHA-256 pin(s) via CLI or allowlist file
./gguf_scan --pin <64-hex-sha256> model.gguf
./gguf_scan -r --pin-file trusted_templates.sha256 ~/.ollama/models/blobs

# Machine-readable RFC 8259 JSON array output: alerts emit {"category":"...","message":"..."}
./gguf_scan --json model.gguf [other.gguf ...]

# Recursively audit local model caches (LM Studio, Hugging Face, Ollama blobs)
./gguf_scan -r ~/.ollama/models/blobs ~/.cache/huggingface/hub ~/.lmstudio/models
./gguf_scan -r --json ~/.cache/huggingface/hub

# Active CDR remediation (atomic write + post-sanitize verification)
./gguf_scan --sanitize clean.gguf suspect.gguf

# Also strip all existing chat_template/prompt_prefix keys and install a trusted upstream template
./gguf_scan --sanitize clean.gguf --replace-template upstream_chat_template.jinja suspect.gguf

# Help & version
./gguf_scan --help
./gguf_scan --version
```

Exit codes (when scanning multiple files, `2` takes precedence over `1`):
- `0` — clean (no alerts) / sanitization succeeded and verified clean / `--help` or `--version`
- `1` — one or more alerts, malformed GGUF, unsafe/truncated input refused by `--sanitize`, or remaining un-remediated alerts after `--sanitize`
- `2` — usage or I/O error (e.g. missing file, directory without `-r`, in-place `--sanitize`, or invalid `--pin`/`--pin-file`)

## Scope & Limitations

`gguf-scan` is a static file-structure, dead-space, metadata/template, and zero-scale weight inspector:
- **Neural weight-space backdoors (e.g. Microsoft Lazarus / dormant-neuron edits):** Backdoors trained or surgically edited into active floating-point/quantized weights cannot be reliably detected statically from a single standalone GGUF without prohibitive false-positive rates (as documented in arXiv:2611.15118). Pin trusted model sources, override chat templates (`--chat-template-file` / Ollama `Modelfile`), and sandbox agents with shell/tool access.
- **Arbitrary template obfuscation:** Without `--pin`, static pattern and Jinja tag analysis catches known SSTI gadgets, droppers, and content-trigger branches, but is not a replacement for pinning a known-good template or running inside a hardened Jinja2 sandbox.
