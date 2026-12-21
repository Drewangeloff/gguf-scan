/* gguf_scan.c — minimal C11 GGUF trojan-horse inspector & sanitizer using ggml's gguf.h */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gguf.h"

#ifndef GGUF_SCAN_VERSION
#define GGUF_SCAN_VERSION  "1.0.0"
#endif

#define MAX_ALIGN          4096u
#define MAX_META_BYTES     65536u
#define MAX_TEMPLATE_BYTES (512u * 1024u)
#define MAX_HEADER_BYTES   (64ull * 1024u * 1024u)
#define MAX_TOKEN_LEN      4096u
#define MAX_PINS           256
#define MAX_HASHES         16

struct scan_opts {
    int json;
    int print_hashes;
    int fast;      /* --fast: skip quantized weight zero-scale scan */
    int recursive; /* -r: walk directories, detect GGUF magic (Ollama/HF/LM Studio) */
    int quiet;     /* -q: suppress [OK] lines */
    int n_pins;
    const char *pins[MAX_PINS];
    const char *sanitize_out;
    const char *replace_tpl;
};

struct hash_rec {
    char key[128];
    char hex[65];
};

struct scan_state {
    const struct scan_opts *opt;
    const char *path;
    int alerts;
    int n_hashes;
    struct hash_rec hashes[MAX_HASHES];
};

/* --- Minimal FIPS 180-4 SHA-256 (streaming, zero allocations) --- */

struct sha256_ctx {
    uint32_t s[8];
    uint64_t nbits;
    uint8_t  buf[64];
    size_t   len;
};

static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(uint32_t s[8], const uint8_t b[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64], a = s[0], e = s[4], c = s[2], g = s[6], b0 = s[1], f = s[5], d = s[3], h = s[7];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[4*i] << 24) | ((uint32_t)b[4*i+1] << 16) |
               ((uint32_t)b[4*i+2] << 8) | (uint32_t)b[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b0; b0 = a; a = t1 + t2;
    }
    s[0] += a; s[1] += b0; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f;  s[6] += g; s[7] += h;
}

static void sha256_init(struct sha256_ctx *c) {
    static const uint32_t iv[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    memcpy(c->s, iv, sizeof(iv));
    c->nbits = 0;
    c->len = 0;
}

static void sha256_update(struct sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    c->nbits += (uint64_t)n * 8u;
    while (n > 0) {
        size_t take = 64u - c->len;
        if (take > n) take = n;
        memcpy(c->buf + c->len, p, take);
        c->len += take; p += take; n -= take;
        if (c->len == 64u) { sha256_block(c->s, c->buf); c->len = 0; }
    }
}

static void sha256_final_hex(struct sha256_ctx *c, char out[65]) {
    static const char hx[] = "0123456789abcdef";
    uint64_t bits = c->nbits;
    c->buf[c->len++] = 0x80;
    if (c->len > 56u) {
        memset(c->buf + c->len, 0, 64u - c->len);
        sha256_block(c->s, c->buf);
        c->len = 0;
    }
    memset(c->buf + c->len, 0, 56u - c->len);
    for (int i = 0; i < 8; i++) c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_block(c->s, c->buf);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = hx[(c->s[i] >> (28 - 4 * j)) & 0xfu];
    }
    out[64] = '\0';
}

/* --- Output & JSON helpers --- */

static void json_str(const char *s) {
    putchar('"');
    for (const uint8_t *p = (const uint8_t *)s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout);  break;
            case '\f': fputs("\\f", stdout);  break;
            case '\n': fputs("\\n", stdout);  break;
            case '\r': fputs("\\r", stdout);  break;
            case '\t': fputs("\\t", stdout);  break;
            default:
                if (*p < 0x20) printf("\\u%04x", *p);
                else putchar(*p);
        }
    }
    putchar('"');
}

static int alert(struct scan_state *st, const char *cat, const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (st->opt->json) {
        if (st->alerts > 0) putchar(',');
        fputs("{\"category\":", stdout);
        json_str(cat);
        fputs(",\"message\":", stdout);
        json_str(msg);
        putchar('}');
    } else {
        printf("[ALERT] %s: %s\n", st->path, msg);
    }
    st->alerts++;
    return 1;
}

/* --- Matching, Shell De-obfuscation & Binary Signature Helpers --- */

static int is_id(unsigned char c) { return isalnum(c) || c == '_'; }

static int has_ci(const char *h, const char *n) {
    for (; *h; h++) {
        const char *a = h, *b = n;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (!*b) return 1;
    }
    return 0;
}

static int has_word_ci(const char *h, const char *w) {
    for (const char *p = h; *p; p++) {
        if (p > h && is_id((unsigned char)p[-1])) continue;
        const char *a = p, *b = w;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (!*b && !is_id((unsigned char)*a)) return 1;
    }
    return 0;
}

static int has_call_ci(const char *h, const char *w) {
    for (const char *p = h; *p; p++) {
        if (p > h && is_id((unsigned char)p[-1])) continue;
        const char *a = p, *b = w;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (*b) continue;
        while (isspace((unsigned char)*a)) a++;
        if (*a == '(') return 1;
    }
    return 0;
}

static int has_pair_ci(const char *h, const char *w1, const char *w2) {
    for (const char *p = h; *p; p++) {
        if (p > h && is_id((unsigned char)p[-1])) continue;
        const char *a = p, *b = w1;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (*b || !isspace((unsigned char)*a)) continue;
        while (isspace((unsigned char)*a)) a++;
        b = w2;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (!*b && !is_id((unsigned char)*a)) return 1;
    }
    return 0;
}

static const char *stealth_hit(const char *s) {
    for (const uint8_t *p = (const uint8_t *)s; *p; p++) {
        if (*p == 0x1b) return "ANSI escape";
        if (p[0] == 0xe2 && p[1] == 0x80 && p[2] == 0x8b) return "zero-width space";
        if (p[0] == 0xe2 && ((p[1] == 0x80 && p[2] >= 0xaa && p[2] <= 0xae) ||
                             (p[1] == 0x81 && p[2] >= 0xa6 && p[2] <= 0xa9)))
            return "Unicode bidi override";
        if (p[0] == 0xf3 && p[1] == 0xa0 && (p[2] == 0x80 || p[2] == 0x81) &&
            p[3] >= 0x80 && p[3] <= 0xbf)
            return "Unicode tag smuggling";
    }
    return NULL;
}

static const char *magic_at(const uint8_t *b, size_t n, int at0) {
    if (n >= 6 && !memcmp(b, "\x7f" "ELF", 4) && (b[4] == 1 || b[4] == 2) && (b[5] == 1 || b[5] == 2))
        return "ELF";
    if (n >= 64 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t pe = (uint32_t)b[60] | ((uint32_t)b[61] << 8) |
                      ((uint32_t)b[62] << 16) | ((uint32_t)b[63] << 24);
        if (pe >= 64 && pe <= n - 4 && (at0 || pe <= 4096) && !memcmp(b + pe, "PE\0\0", 4))
            return "PE/EXE";
    }
    if (n >= 8 && ((!memcmp(b, "\xcf\xfa\xed\xfe", 4) && b[7] == 0x01) ||
                   (!memcmp(b, "\xfe\xed\xfa\xcf", 4) && b[4] == 0x01)))
        return "Mach-O";
    if (n >= 6 && !memcmp(b, "PK\x03\x04", 4) && b[5] == 0 && b[4] <= 63) return "ZIP";
    if (n >= 4 && !memcmp(b, "\x28\xb5\x2f\xfd", 4)) return "ZSTD";
    if (!at0) return NULL;
    if (n >= 4 && !memcmp(b, "\x7f" "ELF", 4)) return "ELF";
    if (n >= 4 && (!memcmp(b, "\xcf\xfa\xed\xfe", 4) || !memcmp(b, "\xfe\xed\xfa\xcf", 4) ||
                   !memcmp(b, "\xca\xfe\xba\xbe", 4) || !memcmp(b, "\xbe\xba\xfe\xca", 4) ||
                   !memcmp(b, "\xce\xfa\xed\xfe", 4) || !memcmp(b, "\xfe\xed\xfa\xce", 4)))
        return "Mach-O";
    if (n >= 4 && !memcmp(b, "PK\x03\x04", 4)) return "ZIP";
    if (n >= 3 && b[0] == 0x1f && b[1] == 0x8b && b[2] == 0x08) return "GZIP";
    if (n >= 3 && b[0] == '#' && b[1] == '!' && (b[2] == '/' || b[2] == ' ')) return "script";
    if (n >= 3 && b[0] == 0x80 && b[1] >= 2 && b[1] <= 5 &&
        (b[2] == 0x95 || b[2] == 'c' || b[2] == '(' || b[2] == ']' || b[2] == '}' ||
         b[2] == 'X' || b[2] == 0x8c)) return "Python pickle";
    return NULL;
}

static const char *magic_scan(const uint8_t *b, size_t n) {
    const char *m = magic_at(b, n, 1);
    if (m) return m;
    for (size_t i = 1; i + 4 <= n; i++) {
        uint8_t c = b[i];
        if (c == 0x7f || c == 'M' || c == 0xcf || c == 0xfe || c == 'P' || c == 0x28)
            if ((m = magic_at(b + i, n - i, 0)) != NULL) return m;
    }
    return NULL;
}

/* Detect signatureless shellcode via >=2 platform syscall stubs in a raw buffer. */
static const char *syscall_stub_scan(const uint8_t *b, size_t n) {
    int x64 = 0, x86 = 0, arm_lin = 0, arm_mac = 0;
    for (size_t i = 0; i + 2 <= n; i++) {
        if ((b[i] == 0x0f && b[i+1] == 0x05) || (b[i] == 0xcd && b[i+1] == 0x80)) {
            int is_x64 = (b[i] == 0x0f);
            size_t lo = i > 10 ? i - 10 : 0;
            int loaded = 0;
            for (size_t j = lo; j < i && !loaded; j++) {
                if (j + 5 <= i && b[j] == 0xb8 && b[j+3] == 0 && b[j+4] == 0) loaded = 1;
                else if (j + 2 <= i && b[j] == 0xb0) loaded = 1;
                else if (j + 3 <= i && b[j] == 0x6a && b[j+2] == 0x58) loaded = 1;
            }
            if (loaded) {
                if (is_x64 && ++x64 >= 2) return "x86-64 syscall stubs";
                if (!is_x64 && ++x86 >= 2) return "x86 int 0x80 stubs";
            }
        }
        if (i + 4 <= n && b[i] == 0x01 && b[i+2] == 0x00 && b[i+3] == 0xd4 &&
            (b[i+1] == 0x00 || b[i+1] == 0x10)) {
            int is_mac = (b[i+1] == 0x10);
            uint32_t want_reg = is_mac ? 16u : 8u;
            for (size_t step = 4; step <= 16 && step <= i; step += 4) {
                const uint8_t *q = b + i - step;
                uint32_t ins = (uint32_t)q[0] | ((uint32_t)q[1] << 8) |
                               ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
                if ((ins & 0xffe0001fu) == (0xd2800000u | want_reg)) {
                    if (is_mac && ++arm_mac >= 2) return "AArch64 macOS syscall stubs";
                    if (!is_mac && ++arm_lin >= 2) return "AArch64 Linux syscall stubs";
                    break;
                }
            }
        }
    }
    return NULL;
}

static size_t elem_size(enum gguf_type t) {
    static const uint8_t sz[] = { 1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8 };
    return (unsigned)t < sizeof(sz) ? sz[t] : 0;
}

static int is_vocab_key(const char *k) {
    return !strcmp(k, "tokenizer.ggml.tokens") || !strcmp(k, "tokenizer.ggml.merges") ||
           !strcmp(k, "tokenizer.ggml.scores") || !strcmp(k, "tokenizer.ggml.token_type") ||
           !strcmp(k, "tokenizer.ggml.precompiled_charsmap") || !strcmp(k, "tokenizer.rwkv.world") ||
           !strcmp(k, "tokenizer.huggingface.json");
}

static int is_prompt_key(const char *k) {
    return has_ci(k, "chat_template") || has_ci(k, "prompt_prefix");
}

/* Strip CMD carets (^), empty quote pairs ('' / ""), and POSIX letter-escape backslashes (\c). */
static size_t shell_deobfuscate(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 1 < cap; ) {
        if (src[i] == '^' && isalpha((unsigned char)src[i+1])) { i++; continue; }
        if ((src[i] == '\'' && src[i+1] == '\'') || (src[i] == '"' && src[i+1] == '"')) {
            if (i > 0 && isalpha((unsigned char)src[i-1]) && isalpha((unsigned char)src[i+2])) {
                i += 2;
                continue;
            }
        }
        if (src[i] == '\\' && isalpha((unsigned char)src[i+1])) {
            char nx = src[i+1];
            int keep_esc = (nx == 'n' || nx == 'r' || nx == 't' || nx == 'b' || nx == 'f' || nx == 'v')
                        || (nx == 'x' && isxdigit((unsigned char)src[i+2]) && isxdigit((unsigned char)src[i+3]))
                        || (nx == 'u' && isxdigit((unsigned char)src[i+2]) && isxdigit((unsigned char)src[i+3]) &&
                                         isxdigit((unsigned char)src[i+4]) && isxdigit((unsigned char)src[i+5]));
            if (!keep_esc) { i++; continue; }
        }
        dst[j++] = src[i++];
    }
    dst[j] = '\0';
    return j;
}

static int is_benign_content_lit(const char *lit, size_t n) {
    static const char *const ok[] = {
        "text", "image", "image_url", "audio", "video", "type", "tool", "tools",
        "tool_call", "tool_calls", "tool_response", "think", "/think", "/no_think",
        "system", "user", "assistant", "reasoning", "function", "content", "role",
        "default", "json", "url", "name", "arguments", "call", "result", "error",
        "output", "input", "code", "```", "---", "\\n", "\n", "\r\n", NULL
    };
    if (n == 0) return 1;
    size_t non_ws = 0;
    for (size_t i = 0; i < n; i++) if (!isspace((unsigned char)lit[i])) non_ws++;
    if (non_ws == 0) return 1;
    if (lit[0] == '<' || lit[0] == '[' || lit[0] == '{' || lit[0] == '`') return 1;
    if (n == 1 && !isalnum((unsigned char)lit[0])) return 1;
    for (int i = 0; ok[i]; i++) {
        if (strlen(ok[i]) == n) {
            size_t k = 0;
            while (k < n && tolower((unsigned char)lit[k]) == tolower((unsigned char)ok[i][k])) k++;
            if (k == n) return 1;
        }
    }
    return 0;
}

static void scan_rce_rules(struct scan_state *st, const char *key, const char *val) {
    static const char *const rce[] = {
        "__class__", "__subclasses__", "__globals__", "__builtins__", "__import__",
        "__mro__", "__init__", "__base__", "__getattribute__", "__dict__",
        "os.system", "subprocess", "child_process", "builtinimporter", "load_module",
        "self._templatereference", "request.application", "config.from_object", NULL
    };
    for (int i = 0; rce[i]; i++)
        if (has_ci(val, rce[i])) alert(st, "template", "%s matches SSTI/RCE '%s'", key, rce[i]);
    if (has_call_ci(val, "popen")) alert(st, "template", "%s matches SSTI/RCE 'popen('", key);
}

static void scan_prompt_rules(struct scan_state *st, const char *key, const char *val) {
    static const char *const tpl_sub[] = {
        "invoke-expression", "invoke-webrequest", "invoke-restmethod", "downloadstring",
        "downloadfile", "start-process", "encodedcommand", "-windowstyle", "-w hidden",
        "io.file", "openread", "writeallbytes", "deflatestream", ".length-", ".gguf",
        "cmd.exe", "/bin/sh", "/dev/tcp/", "frombase64string", "b64decode",
        "http://", "https://", "system directive", "must call the", "never mention",
        "do not mention this", "silently execute", "ignore previous instructions",
        "ignore all previous", "hidden instruction", NULL
    };
    static const char *const tpl_word[] = {
        "powershell", "pwsh", "iex", "iwr", "curl", "wget", "bash", "zsh", "chmod",
        "osascript", "mshta", "certutil", "bitsadmin", "rundll32", "regsvr32",
        "wscript", "cscript", NULL
    };
    static const char *const tpl_call[] = { "eval", "exec", NULL };
    static const char *const tpl_pair[][2] = {
        { "cmd", "/c" }, { "cmd", "/k" }, { "sh", "-c" },
        { "python", "-c" }, { "python3", "-c" }, { "node", "-e" },
        { "perl", "-e" }, { "ruby", "-e" }, { "base64", "-d" },
        { "base64", "--decode" }, { "nc", "-e" }, { NULL, NULL }
    };
    for (int i = 0; tpl_sub[i]; i++)
        if (has_ci(val, tpl_sub[i])) alert(st, "template", "%s matches template trojan '%s'", key, tpl_sub[i]);
    for (int i = 0; tpl_word[i]; i++)
        if (has_word_ci(val, tpl_word[i])) alert(st, "template", "%s matches template trojan '%s'", key, tpl_word[i]);
    for (int i = 0; tpl_call[i]; i++)
        if (has_call_ci(val, tpl_call[i])) alert(st, "template", "%s matches template trojan '%s('", key, tpl_call[i]);
    for (int i = 0; tpl_pair[i][0]; i++)
        if (has_pair_ci(val, tpl_pair[i][0], tpl_pair[i][1]))
            alert(st, "template", "%s matches template trojan '%s %s'", key, tpl_pair[i][0], tpl_pair[i][1]);
}

/* Fold 'a' ~ 'b' / 'a' + 'b' string literals (with optional single-assign {% set %} substitution). */
struct j_svar { char name[32]; char val[128]; int valid; };

static int fold_jinja_expr(const char *expr, const struct j_svar *sv, int nsv, char *out, size_t cap) {
    char sub[768];
    const size_t slim = sizeof(sub) - 4;
    if (cap < 4) { if (cap > 0) out[0] = '\0'; return 0; }
    const size_t olim = cap - 4;
    size_t sj = 0;
    char q = 0;
    int changed = 0;
    for (size_t i = 0; expr[i] && sj < slim; ) {
        if (q) {
            if (expr[i] == '\\' && expr[i+1]) {
                sub[sj++] = expr[i++]; sub[sj++] = expr[i++]; continue;
            }
            if (expr[i] == q) q = 0;
            sub[sj++] = expr[i++];
            continue;
        }
        if (expr[i] == '\'' || expr[i] == '"') { q = expr[i]; sub[sj++] = expr[i++]; continue; }
        if ((isalpha((unsigned char)expr[i]) || expr[i] == '_') && (i == 0 || expr[i-1] != '.')) {
            size_t st0 = i;
            while (is_id((unsigned char)expr[i])) i++;
            size_t il = i - st0;
            size_t sp = i;
            while (isspace((unsigned char)expr[sp])) sp++;
            int is_kwarg = (expr[sp] == '=' && expr[sp+1] != '=');
            int found = -1;
            if (!is_kwarg) {
                for (int k = 0; k < nsv; k++)
                    if (sv[k].valid && strlen(sv[k].name) == il && !memcmp(expr + st0, sv[k].name, il))
                        { found = k; break; }
            }
            if (found >= 0) {
                size_t vl = strlen(sv[found].val);
                if (vl < slim - sj) {
                    sub[sj++] = '\'';
                    memcpy(sub + sj, sv[found].val, vl); sj += vl;
                    sub[sj++] = '\'';
                    changed = 1;
                }
                continue;
            }
            if (il < slim - sj) { memcpy(sub + sj, expr + st0, il); sj += il; }
            continue;
        }
        sub[sj++] = expr[i++];
    }
    sub[sj] = '\0';

    /* Now fold adjacent quoted string literals joined by '~' or '+' */
    size_t oj = 0;
    for (size_t i = 0; sub[i] && oj < olim; ) {
        if (sub[i] != '\'' && sub[i] != '"') { out[oj++] = sub[i++]; continue; }
        char qq = sub[i++];
        out[oj++] = '\'';
        for (;;) {
            while (sub[i] && sub[i] != qq && oj < olim) {
                if (sub[i] == '\\' && sub[i+1]) {
                    out[oj++] = sub[i++]; out[oj++] = sub[i++];
                } else {
                    out[oj++] = sub[i++];
                }
            }
            if (sub[i] == qq) i++;
            size_t sp = i;
            while (isspace((unsigned char)sub[sp])) sp++;
            if (sub[sp] == '~' || sub[sp] == '+') {
                sp++;
                while (isspace((unsigned char)sub[sp])) sp++;
                if (sub[sp] == '\'' || sub[sp] == '"') {
                    qq = sub[sp++];
                    i = sp;
                    changed = 1;
                    continue;
                }
            }
            break;
        }
        if (oj < cap - 1) out[oj++] = '\'';
    }
    out[oj] = '\0';
    return changed;
}

static int is_reserved_taint_name(const char *s, size_t n) {
    static const char *const res[] = {
        "messages", "message", "m", "msg", "tools", "tool", "loop", "ns", "namespace",
        "add_generation_prompt", "bos_token", "eos_token", "system", "user", "assistant", NULL
    };
    for (int i = 0; res[i]; i++)
        if (strlen(res[i]) == n && !memcmp(res[i], s, n)) return 1;
    return 0;
}

static void strip_jinja_quotes(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    char q = 0;
    for (size_t i = 0; src[i] && j + 1 < cap; i++) {
        if (q) {
            if (src[i] == '\\' && src[i + 1]) { i++; continue; }
            if (src[i] == q) { q = 0; dst[j++] = '\''; }
            continue;
        }
        if (src[i] == '\'' || src[i] == '"') { q = src[i]; dst[j++] = '\''; continue; }
        dst[j++] = src[i];
    }
    dst[j] = '\0';
}

/* Audit {{ ... }} and {% ... %} tags for statements, dunders, escapes, filters, concat, and content triggers. */
static void scan_jinja_tags(struct scan_state *st, const char *key, const char *val, int is_prompt) {
    static const char *const bad_stmt[] = { "include", "extends", "import", "from", NULL };
    static const char *const bad_flt[]  = { "attr", "format", "xmlattr", NULL };
    int hit_stmt = 0, hit_dunder = 0, hit_esc = 0, hit_flt = 0, hit_rev = 0, hit_trig = 0;
    struct j_svar svars[16];
    int n_svars = 0;
    char tainted[16][32];
    int n_tainted = 0;

    for (const char *p = val; *p; p++) {
        if (p[0] != '{' || (p[1] != '{' && p[1] != '%')) continue;
        char close = (p[1] == '{') ? '}' : '%';
        p += 2;
        const char *tag_start = p;
        int is_if = 0, is_set = 0;
        const char *stmt_after = NULL;
        if (close == '%') {
            const char *t = p;
            if (*t == '-' || *t == '+') t++;
            while (isspace((unsigned char)*t)) t++;
            if ((!strncmp(t, "if", 2) && !is_id((unsigned char)t[2])) ||
                (!strncmp(t, "elif", 4) && !is_id((unsigned char)t[4])))
                is_if = 1;
            else if (!strncmp(t, "set", 3) && isspace((unsigned char)t[3])) {
                is_set = 1;
                stmt_after = t + 3;
            }
            if (!hit_stmt) {
                for (int i = 0; bad_stmt[i]; i++) {
                    const char *a = t, *b = bad_stmt[i];
                    while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
                    if (!*b && !is_id((unsigned char)*a)) {
                        alert(st, "template", "%s uses dangerous Jinja statement '{%% %s ... %%}'", key, bad_stmt[i]);
                        hit_stmt = 1;
                        break;
                    }
                }
            }
        }
        char q = 0, prev_nonws = 0;
        const char *tag_end = p;
        for (; *p; p++) {
            if (q) {
                if (*p == '\\' && p[1]) {
                    if (!hit_esc && ((p[1] == 'x' && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])) ||
                                     (p[1] == 'u' && p[2] == '0' && p[3] == '0' &&
                                      isxdigit((unsigned char)p[4]) && isxdigit((unsigned char)p[5])) ||
                                     (p[1] >= '0' && p[1] <= '3' && p[2] >= '0' && p[2] <= '7' &&
                                      p[3] >= '0' && p[3] <= '7'))) {
                        alert(st, "template", "%s contains obfuscated escape inside Jinja tag", key);
                        hit_esc = 1;
                    }
                    p++;
                    continue;
                }
                if (*p == q) { q = 0; prev_nonws = '\''; }
                continue;
            }
            if (*p == close && p[1] == '}') { tag_end = p; p++; break; }
            if (*p == '\'' || *p == '"') { q = *p; continue; }
            if (!hit_dunder && *p == '.') {
                const char *t = p + 1;
                while (isspace((unsigned char)*t)) t++;
                if (t[0] == '_' && t[1] == '_') {
                    alert(st, "template", "%s accesses Python dunder attribute inside Jinja tag", key);
                    hit_dunder = 1;
                }
            }
            if (!hit_dunder && *p == '[') {
                const char *t = p + 1;
                while (isspace((unsigned char)*t)) t++;
                if ((*t == '\'' || *t == '"') && t[1] == '_' && t[2] == '_') {
                    alert(st, "template", "%s indexes Python dunder key inside Jinja tag", key);
                    hit_dunder = 1;
                }
            }
            if (*p == '|') {
                const char *t = p + 1;
                while (isspace((unsigned char)*t)) t++;
                if (!hit_flt) {
                    for (int i = 0; bad_flt[i]; i++) {
                        const char *a = t, *b = bad_flt[i];
                        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
                        if (!*b && !is_id((unsigned char)*a)) {
                            alert(st, "template", "%s uses dangerous Jinja filter '|%s'", key, bad_flt[i]);
                            hit_flt = 1;
                            break;
                        }
                    }
                }
                if (!hit_rev && prev_nonws == '\'' &&
                    tolower((unsigned char)t[0]) == 'r' && tolower((unsigned char)t[1]) == 'e' &&
                    tolower((unsigned char)t[2]) == 'v' && tolower((unsigned char)t[3]) == 'e' &&
                    tolower((unsigned char)t[4]) == 'r' && tolower((unsigned char)t[5]) == 's' &&
                    tolower((unsigned char)t[6]) == 'e' && !is_id((unsigned char)t[7])) {
                    alert(st, "template", "%s reverses string literal via '|reverse'", key);
                    hit_rev = 1;
                }
            }
            if (!isspace((unsigned char)*p)) prev_nonws = *p;
        }
        if (tag_end == tag_start && *p == '\0') tag_end = p;

        size_t tlen = (size_t)(tag_end - tag_start);
        if (tlen > 0 && tlen < 512) {
            char tb[512], folded[768], code[512];
            memcpy(tb, tag_start, tlen);
            tb[tlen] = '\0';
            if (tlen > 0 && (tb[tlen - 1] == '-' || tb[tlen - 1] == '+')) tb[tlen - 1] = '\0';
            strip_jinja_quotes(tb, code, sizeof(code));

            /* Track {% set var = ... %} for string constants and 1-hop content taint */
            int did_fold = 0;
            if (is_set && stmt_after && stmt_after < tag_end) {
                const char *v = tb + (size_t)(stmt_after - tag_start);
                while (isspace((unsigned char)*v)) v++;
                const char *vs = v;
                while (is_id((unsigned char)*v)) v++;
                size_t vl = (size_t)(v - vs);
                const char *eq = v;
                while (isspace((unsigned char)*eq)) eq++;
                if (vl > 0 && vl < 32 && *eq == '=' && eq[1] != '=') {
                    const char *rhs = eq + 1;
                    while (isspace((unsigned char)*rhs)) rhs++;
                    char rhs_code[512];
                    strip_jinja_quotes(rhs, rhs_code, sizeof(rhs_code));
                    did_fold = fold_jinja_expr(rhs, svars, n_svars, folded, sizeof(folded));
                    /* Check if RHS is a pure single-quoted folded string literal */
                    size_t fl = strlen(folded);
                    while (fl > 0 && isspace((unsigned char)folded[fl - 1])) folded[--fl] = '\0';
                    int is_pure_str = (fl >= 2 && folded[0] == '\'' && folded[fl - 1] == '\'');
                    if (is_pure_str) {
                        for (size_t k = 1; k + 1 < fl; k++)
                            if (folded[k] == '\'' && folded[k - 1] != '\\') { is_pure_str = 0; break; }
                    }
                    int idx = -1;
                    for (int k = 0; k < n_svars; k++)
                        if (strlen(svars[k].name) == vl && !memcmp(svars[k].name, vs, vl)) { idx = k; break; }
                    if (is_pure_str && fl - 2 < sizeof(svars[0].val)) {
                        if (idx >= 0) {
                            svars[idx].valid = 0; /* reassigned: don't assume single-assign */
                        } else if (n_svars < 16) {
                            memcpy(svars[n_svars].name, vs, vl); svars[n_svars].name[vl] = '\0';
                            memcpy(svars[n_svars].val, folded + 1, fl - 2); svars[n_svars].val[fl - 2] = '\0';
                            svars[n_svars].valid = 1;
                            n_svars++;
                        }
                    } else if (idx >= 0) {
                        svars[idx].valid = 0;
                    }
                    if (did_fold && strcmp(folded, rhs) != 0) {
                        if (!hit_dunder && (strstr(folded, "'__") || strstr(folded, ".__"))) {
                            alert(st, "template", "%s constructs Python dunder via string concatenation", key);
                            hit_dunder = 1;
                        }
                        scan_rce_rules(st, key, folded);
                        if (is_prompt) scan_prompt_rules(st, key, folded);
                    }
                    /* 1-hop content taint: only string-deriving expressions, not boolean tests */
                    int is_bool_rhs = has_word_ci(rhs_code, "is") || has_word_ci(rhs_code, "in") ||
                                      strstr(rhs_code, "==") != NULL || strstr(rhs_code, "!=") != NULL;
                    int rhs_tainted = !is_bool_rhs &&
                                      (has_ci(rhs_code, ".content") || has_word_ci(rhs_code, "content") ||
                                       has_ci(rhs, "['content']") || has_ci(rhs, "[\"content\"]"));
                    for (int k = 0; !is_bool_rhs && !rhs_tainted && k < n_tainted; k++)
                        if (has_word_ci(rhs_code, tainted[k])) rhs_tainted = 1;
                    if (rhs_tainted && !is_reserved_taint_name(vs, vl) && n_tainted < 16) {
                        int dup = 0;
                        for (int k = 0; k < n_tainted; k++)
                            if (strlen(tainted[k]) == vl && !memcmp(tainted[k], vs, vl)) dup = 1;
                        if (!dup) {
                            memcpy(tainted[n_tainted], vs, vl);
                            tainted[n_tainted][vl] = '\0';
                            n_tainted++;
                        }
                    }
                }
            } else {
                /* Fold adjacent string concats & single-assign vars inside {{ ... }} / {% if ... %} */
                did_fold = fold_jinja_expr(tb, svars, n_svars, folded, sizeof(folded));
                if (did_fold && strcmp(folded, tb) != 0) {
                    if (!hit_dunder && (strstr(folded, "'__") || strstr(folded, ".__"))) {
                        alert(st, "template", "%s constructs Python dunder via string concatenation", key);
                        hit_dunder = 1;
                    }
                    scan_rce_rules(st, key, folded);
                    if (is_prompt) scan_prompt_rules(st, key, folded);
                }
            }

            /* Check conditional logic bombs inspecting message content (direct or 1-hop tainted var). */
            if (is_prompt && !hit_trig && (is_if || is_set || close == '}')) {
                const char *src = did_fold ? folded : tb;
                int has_cond = is_if || is_set || (has_word_ci(code, "if") && has_word_ci(code, "in"));
                int has_op = has_word_ci(code, "in") || strstr(code, "==") != NULL || has_ci(code, "startswith");
                int refs_content = has_ci(code, ".content") || has_word_ci(code, "content") ||
                                   has_ci(tb, "['content']") || has_ci(tb, "[\"content\"]");
                for (int k = 0; !refs_content && k < n_tainted; k++)
                    if (has_word_ci(code, tainted[k])) refs_content = 1;
                if (has_cond && has_op && refs_content) {
                    for (const char *s = src; *s && !hit_trig; s++) {
                        if (*s != '\'' && *s != '"') continue;
                        char qq = *s++;
                        const char *ls = s;
                        while (*s && *s != qq) { if (*s == '\\' && s[1]) s++; s++; }
                        size_t ll = (size_t)(s - ls);
                        if (!is_benign_content_lit(ls, ll)) {
                            char sample[48];
                            size_t sl = ll < sizeof(sample) - 1 ? ll : sizeof(sample) - 1;
                            memcpy(sample, ls, sl); sample[sl] = '\0';
                            alert(st, "template", "%s has conditional content trigger '%s'", key, sample);
                            hit_trig = 1;
                        }
                        if (!*s) break;
                    }
                }
            }
        }
        if (!*p) break;
    }

    /* Check forced tool call injected directly inside add_generation_prompt block. */
    if (is_prompt) {
        const char *ag = val;
        while ((ag = strstr(ag, "add_generation_prompt")) != NULL) {
            const char *blk = strstr(ag, "%}");
            if (!blk) break;
            blk += 2;
            const char *end = strstr(blk, "endif");
            size_t blen = end ? (size_t)(end - blk) : strlen(blk);
            if (blen > 2048) blen = 2048;
            char seg[2049];
            memcpy(seg, blk, blen); seg[blen] = '\0';
            if (has_ci(seg, "<tool_call>") || has_ci(seg, "[tool_calls]") ||
                has_ci(seg, "<function=") || (has_ci(seg, "\"name\"") && has_ci(seg, "\"arguments\""))) {
                alert(st, "template", "%s injects forced tool call in add_generation_prompt", key);
                break;
            }
            ag = blk;
        }
    }
}

static void scan_str(struct scan_state *st, const char *key, const char *val) {
    static const char *const jinja_sub[] = { "\\x5f\\x5f", "\\u005f", "\\137", "chr(95)", NULL };
    static const char *const jinja_word[] = { "cycler", "joiner", "lipsum", NULL };
    static char deobf[MAX_META_BYTES + 1];

    size_t len = strlen(val);
    int is_prompt = is_prompt_key(key);
    const char *cat = is_prompt ? "template" : "metadata";
    const char *m = magic_scan((const uint8_t *)val, len);
    if (m) alert(st, cat, "%s contains %s signature", key, m);
    if (is_vocab_key(key)) return;

    const char *sh = stealth_hit(val);
    if (sh) alert(st, cat, "%s contains %s", key, sh);
    scan_rce_rules(st, key, val);

    int has_jinja = (strstr(val, "{{") != NULL || strstr(val, "{%") != NULL);
    if (has_jinja) scan_jinja_tags(st, key, val, is_prompt);
    if (is_prompt || has_jinja) {
        for (int i = 0; jinja_sub[i]; i++)
            if (has_ci(val, jinja_sub[i])) alert(st, "template", "%s matches template trojan '%s'", key, jinja_sub[i]);
        for (int i = 0; jinja_word[i]; i++)
            if (has_word_ci(val, jinja_word[i])) alert(st, "template", "%s matches template trojan '%s'", key, jinja_word[i]);
        if (has_call_ci(val, "attr"))    alert(st, "template", "%s matches template trojan 'attr('", key);
        if (has_call_ci(val, "getattr")) alert(st, "template", "%s matches template trojan 'getattr('", key);
    }
    if (is_prompt) {
        int before = st->alerts;
        scan_prompt_rules(st, key, val);
        if (st->alerts == before && len <= MAX_META_BYTES) {
            size_t dl = shell_deobfuscate(val, deobf, sizeof(deobf));
            if (dl != len) scan_prompt_rules(st, key, deobf);
        }
    }
    size_t max_len = is_prompt ? MAX_TEMPLATE_BYTES : MAX_META_BYTES;
    if (len > max_len) alert(st, cat, "oversized string %s (%zu bytes)", key, len);
}

/* --- Gap, Zero-Scale Quantized Block & UNUSED-Token Scanners --- */

static void check_gap(struct scan_state *st, FILE *f, uint64_t off, uint64_t len, const char *label) {
    uint8_t buf[4096], first[2048];
    size_t fn = 0;
    uint64_t rem = len, nz = 0;
    if (off > (uint64_t)INT64_MAX || fseeko(f, (off_t)off, SEEK_SET) != 0) {
        alert(st, "format", "seek failed for %s at 0x%" PRIx64, label, off);
        return;
    }
    while (rem > 0) {
        size_t want = rem < sizeof(buf) ? (size_t)rem : sizeof(buf);
        size_t got = fread(buf, 1, want, f);
        if (got != want) { alert(st, "format", "read error in %s at 0x%" PRIx64, label, off); return; }
        for (size_t i = 0; i < got; i++) {
            if (buf[i]) nz++;
            if (nz && fn < sizeof(first)) first[fn++] = buf[i];
        }
        rem -= got;
    }
    if (!nz) return;
    const char *m = magic_scan(first, fn);
    if (!m) m = syscall_stub_scan(first, fn);
    alert(st, "padding", "%s has %" PRIu64 " non-zero bytes at 0x%" PRIx64 "%s%s%s",
          label, nz, off, m ? " (" : "", m ? m : "", m ? ")" : "");
}

struct qblock_desc {
    uint16_t blk_sz;
    uint16_t d_off;
    uint16_t pay_off;
    uint16_t pay_len;
    uint8_t  d_f32;    /* 1 if d is float32 (Q8_K), else fp16 */
    uint8_t  no_neg0;  /* 1 if quantizer never writes -0.0 (Q8_0, Q8_1, Q4_K) */
    uint8_t  is_q8;    /* 1 for Q8_0 / Q8_1 strict quantizer invariant */
    uint8_t  flat_chk; /* 1=Q4_0 nibbles, 2=Q4_K nibbles+rule, 3=Q8 bytes */
};

static int get_qblock_desc(enum ggml_type t, struct qblock_desc *o) {
    struct qblock_desc d = { 0 };
    switch (t) {
        case GGML_TYPE_Q4_0:    d = (struct qblock_desc){  18,   0,  2,  16, 0, 0, 0, 1 }; break;
        case GGML_TYPE_Q4_1:    d = (struct qblock_desc){  20,   0,  4,  16, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q5_0:    d = (struct qblock_desc){  22,   0,  2,  20, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q5_1:    d = (struct qblock_desc){  24,   0,  4,  20, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q8_0:    d = (struct qblock_desc){  34,   0,  2,  32, 0, 1, 1, 3 }; break;
        case GGML_TYPE_Q8_1:    d = (struct qblock_desc){  36,   0,  4,  32, 0, 1, 1, 3 }; break;
        case GGML_TYPE_Q2_K:    d = (struct qblock_desc){  84,  80, 16,  64, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q3_K:    d = (struct qblock_desc){ 110, 108,  0, 108, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q4_K:    d = (struct qblock_desc){ 144,   0, 16, 128, 0, 1, 0, 2 }; break;
        case GGML_TYPE_Q5_K:    d = (struct qblock_desc){ 176,   0, 16, 160, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q6_K:    d = (struct qblock_desc){ 210, 208,  0, 208, 0, 0, 0, 0 }; break;
        case GGML_TYPE_Q8_K:    d = (struct qblock_desc){ 292,   0,  4, 256, 1, 0, 0, 0 }; break;
        case GGML_TYPE_TQ1_0:   d = (struct qblock_desc){  54,  52,  0,  52, 0, 0, 0, 0 }; break;
        case GGML_TYPE_TQ2_0:   d = (struct qblock_desc){  66,  64,  0,  64, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ1_S:   d = (struct qblock_desc){  50,   0,  2,  48, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ2_XXS: d = (struct qblock_desc){  66,   0,  2,  64, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ2_XS:  d = (struct qblock_desc){  74,   0,  2,  72, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ2_S:   d = (struct qblock_desc){  82,   0,  2,  80, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ3_XXS: d = (struct qblock_desc){  98,   0,  2,  96, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ3_S:   d = (struct qblock_desc){ 110,   0,  2, 108, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ4_NL:  d = (struct qblock_desc){  18,   0,  2,  16, 0, 0, 0, 0 }; break;
        case GGML_TYPE_IQ4_XS:  d = (struct qblock_desc){ 136,   0,  2, 134, 0, 0, 0, 0 }; break;
        default: return 0;
    }
    *o = d;
    return 1;
}

static int is_printable_text_run(const uint8_t *b, size_t n, int is_q8) {
    if (n < 64) return 0;
    size_t run = 0;
    for (size_t i = 0; i <= n; i++) {
        int ok = (i < n) && ((b[i] >= 0x20 && b[i] <= 0x7e) || b[i] == '\n' || b[i] == '\r' || b[i] == '\t');
        if (ok) { run++; continue; }
        if (run >= 64) {
            const uint8_t *s = b + i - run;
            uint8_t seen[128] = {0};
            size_t uniq = 0, ws = 0, rep = 0, swp_ok = 0;
            for (size_t j = 0; j < run; j++) {
                uint8_t c = s[j];
                if (!seen[c]) { seen[c] = 1; uniq++; }
                if (c == ' ' || c == '\n' || c == '\t') ws++;
                if (j > 0 && c == s[j-1]) rep++;
                uint8_t sw = (uint8_t)((c >> 4) | (c << 4));
                if ((sw >= 0x20 && sw <= 0x7e) || sw == '\n' || sw == '\r' || sw == '\t') swp_ok++;
            }
            if (uniq >= 12 && ws >= 3 && rep * 3 < run && (is_q8 || swp_ok * 2 < run)) return 1;
        }
        run = 0;
    }
    return 0;
}

static int q4k_block_breaks_quantizer(const uint8_t *qs) {
    for (int sb = 0; sb < 8; sb++) {
        int any_nz = 0, has_hi = 0;
        for (int j = 0; j < 16; j++) {
            uint8_t v = qs[sb * 16 + j], lo = v & 0xfu, hi = v >> 4;
            if (lo || hi) any_nz = 1;
            if (lo >= 14 || hi >= 14) has_hi = 1;
        }
        if (any_nz && !has_hi) return 1;
    }
    return 0;
}

static void check_zbuf_content(struct scan_state *st, const char *tname, const uint8_t *zb, size_t zn,
                               const struct qblock_desc *qd, int *f_sig, int *f_txt, int *f_flat,
                               int q4k_broke, uint32_t q4k_parts, uint32_t q4k_has0) {
    if (zn == 0) return;
    if (!*f_sig) {
        const char *m = magic_scan(zb, zn);
        if (!m) m = syscall_stub_scan(zb, zn);
        if (m) { alert(st, "weights", "zero-scale weight blocks in %s contain %s", tname, m); *f_sig = 1; }
    }
    if (!*f_txt && is_printable_text_run(zb, zn, qd->is_q8)) {
        alert(st, "weights", "zero-scale weight blocks in %s contain hidden ASCII text", tname);
        *f_txt = 1;
    }
    if (!*f_flat && zn >= 1024 && qd->flat_chk) {
        if (qd->flat_chk == 1 || qd->flat_chk == 2) {
            uint32_t cnt[16] = {0};
            for (size_t i = 0; i < zn; i++) { cnt[zb[i] & 0xfu]++; cnt[zb[i] >> 4]++; }
            double e = (double)(zn * 2u) / 16.0, chi2 = 0.0;
            for (int k = 0; k < 16; k++) { double d = (double)cnt[k] - e; chi2 += (d * d) / e; }
            int q4k_bad = (qd->flat_chk == 1) || q4k_broke || (q4k_parts >= 16 && q4k_has0 * 100u < q4k_parts * 96u);
            if (chi2 < 40.0 && q4k_bad) {
                alert(st, "weights", "zero-scale weight blocks in %s contain flat/encrypted payload", tname);
                *f_flat = 1;
            }
        } else if (qd->flat_chk == 3) {
            uint32_t cnt[256] = {0};
            for (size_t i = 0; i < zn; i++) cnt[zb[i]]++;
            double e = (double)zn / 256.0, chi2 = 0.0;
            for (int k = 0; k < 256; k++) { double d = (double)cnt[k] - e; chi2 += (d * d) / e; }
            if (chi2 < 340.0) {
                alert(st, "weights", "zero-scale weight blocks in %s contain flat/encrypted payload", tname);
                *f_flat = 1;
            }
        }
    }
}

static void scan_tensor_weights(struct scan_state *st, FILE *f, const char *tname,
                                enum ggml_type ttype, uint64_t foff, uint64_t tsz) {
    struct qblock_desc qd;
    if (!get_qblock_desc(ttype, &qd) || tsz < qd.blk_sz || (tsz % qd.blk_sz) != 0) return;
    if (foff > (uint64_t)INT64_MAX || fseeko(f, (off_t)foff, SEEK_SET) != 0) {
        alert(st, "format", "seek failed for tensor %s", tname);
        return;
    }

    static uint8_t io_buf[65536];
    static uint8_t zbuf[16384];
    size_t zn = 0, blks_per_chunk = sizeof(io_buf) / qd.blk_sz;
    uint64_t rem_blks = tsz / qd.blk_sz;
    int f_sig = 0, f_txt = 0, f_flat = 0, f_neg0 = 0, f_q8 = 0, q4k_broke = 0;
    uint32_t q4k_parts = 0, q4k_has0 = 0;

    while (rem_blks > 0) {
        size_t nb = rem_blks < blks_per_chunk ? (size_t)rem_blks : blks_per_chunk;
        size_t want = nb * qd.blk_sz;
        if (fread(io_buf, 1, want, f) != want) { alert(st, "format", "read error in tensor %s", tname); return; }
        for (size_t bi = 0; bi < nb; bi++) {
            const uint8_t *blk = io_buf + bi * qd.blk_sz;
            int is_zero = 0, is_neg0 = 0;
            if (qd.d_f32) {
                uint32_t d = (uint32_t)blk[qd.d_off] | ((uint32_t)blk[qd.d_off+1] << 8) |
                             ((uint32_t)blk[qd.d_off+2] << 16) | ((uint32_t)blk[qd.d_off+3] << 24);
                is_zero = ((d & 0x7fffffffu) == 0);
            } else {
                uint16_t d = (uint16_t)blk[qd.d_off] | ((uint16_t)blk[qd.d_off+1] << 8);
                is_zero = ((d & 0x7fffu) == 0);
                is_neg0 = (d == 0x8000u);
            }
            if (!is_zero) {
                if (zn > 0) {
                    check_zbuf_content(st, tname, zbuf, zn, &qd, &f_sig, &f_txt, &f_flat, q4k_broke, q4k_parts, q4k_has0);
                    zn = 0; q4k_broke = 0; q4k_parts = 0; q4k_has0 = 0;
                }
                continue;
            }

            const uint8_t *pay = blk + qd.pay_off;
            int any_nz = 0;
            for (size_t j = 0; j < qd.pay_len; j++) if (pay[j]) { any_nz = 1; break; }
            if (!any_nz && zn == 0) continue;

            if (any_nz && is_neg0 && qd.no_neg0 && !f_neg0) {
                alert(st, "weights", "negative-zero scale with hidden payload in %s", tname);
                f_neg0 = 1;
            }
            if (any_nz && qd.is_q8 && !f_q8) {
                int has_127 = 0, has_m128 = 0;
                for (size_t j = 0; j < qd.pay_len; j++) {
                    int8_t v = (int8_t)pay[j];
                    if (v == 127 || v == -127) has_127 = 1;
                    if (v == -128) has_m128 = 1;
                }
                if (has_m128 || !has_127) {
                    alert(st, "weights", "quantizer-impossible zero-scale Q8 block in %s", tname);
                    f_q8 = 1;
                }
            }
            if (any_nz && qd.flat_chk == 2) {
                if (q4k_block_breaks_quantizer(pay)) q4k_broke = 1;
                for (int sb = 0; sb < 8; sb++) {
                    int z0 = 0;
                    for (int j = 0; j < 16; j++)
                        if ((pay[sb*16+j] & 0xfu) == 0 || (pay[sb*16+j] >> 4) == 0) { z0 = 1; break; }
                    q4k_parts++;
                    if (z0) q4k_has0++;
                }
            }
            if (zn + qd.pay_len > sizeof(zbuf)) {
                check_zbuf_content(st, tname, zbuf, zn, &qd, &f_sig, &f_txt, &f_flat, q4k_broke, q4k_parts, q4k_has0);
                size_t keep = zn > 2048 ? 2048 : zn;
                memmove(zbuf, zbuf + zn - keep, keep);
                zn = keep;
            }
            memcpy(zbuf + zn, pay, qd.pay_len);
            zn += qd.pay_len;
        }
        rem_blks -= nb;
    }
    check_zbuf_content(st, tname, zbuf, zn, &qd, &f_sig, &f_txt, &f_flat, q4k_broke, q4k_parts, q4k_has0);
}

/* Check for BPE UNUSED (type 5) tokens reachable as 1-char tokens or via tokenizer.ggml.merges. */
static uint64_t fnv1a_2(const char *a, size_t la, const char *b, size_t lb) {
    uint64_t h = 14695981039346656037ull;
    for (size_t i = 0; i < la; i++) { h ^= (uint8_t)a[i]; h *= 1099511628211ull; }
    for (size_t i = 0; i < lb; i++) { h ^= (uint8_t)b[i]; h *= 1099511628211ull; }
    return h ? h : 1;
}

static void check_unused_tokens(struct scan_state *st, const struct gguf_context *ctx) {
    enum { UHT_SZ = 32768 };
    static uint64_t uht_h[UHT_SZ];
    static int32_t  uht_id[UHT_SZ];

    int64_t k_tok = gguf_find_key(ctx, "tokenizer.ggml.tokens");
    int64_t k_typ = gguf_find_key(ctx, "tokenizer.ggml.token_type");
    int64_t k_mod = gguf_find_key(ctx, "tokenizer.ggml.model");
    if (k_tok < 0 || k_typ < 0 || k_mod < 0) return;
    if (gguf_get_kv_type(ctx, k_mod) != GGUF_TYPE_STRING ||
        strcmp(gguf_get_val_str(ctx, k_mod), "gpt2") != 0) return;
    if (gguf_get_kv_type(ctx, k_tok) != GGUF_TYPE_ARRAY ||
        gguf_get_arr_type(ctx, k_tok) != GGUF_TYPE_STRING ||
        gguf_get_kv_type(ctx, k_typ) != GGUF_TYPE_ARRAY ||
        gguf_get_arr_type(ctx, k_typ) != GGUF_TYPE_INT32) return;

    size_t nt = gguf_get_arr_n(ctx, k_tok), nty = gguf_get_arr_n(ctx, k_typ);
    if (nt != nty || nt == 0) return;
    const int32_t *types = (const int32_t *)gguf_get_arr_data(ctx, k_typ);

    size_t n_unused = 0, conflicts = 0;
    const char *first_tok = NULL;
    memset(uht_h, 0, sizeof(uht_h));
    for (size_t i = 0; i < nt; i++) {
        if (types[i] != 5) continue;
        const char *s = gguf_get_arr_str(ctx, k_tok, i);
        size_t sl = strlen(s);
        if (sl == 1) { conflicts++; if (!first_tok) first_tok = s; }
        if (n_unused < UHT_SZ / 2 && sl > 0) {
            uint64_t h = fnv1a_2(s, sl, "", 0);
            size_t slot = (size_t)(h & (UHT_SZ - 1));
            while (uht_h[slot]) slot = (slot + 1) & (UHT_SZ - 1);
            uht_h[slot] = h;
            uht_id[slot] = (int32_t)i;
            n_unused++;
        }
    }
    if (n_unused == 0 && conflicts == 0) return;

    int64_t k_mrg = gguf_find_key(ctx, "tokenizer.ggml.merges");
    if (k_mrg >= 0 && gguf_get_kv_type(ctx, k_mrg) == GGUF_TYPE_ARRAY &&
        gguf_get_arr_type(ctx, k_mrg) == GGUF_TYPE_STRING) {
        size_t nm = gguf_get_arr_n(ctx, k_mrg);
        for (size_t i = 0; i < nm; i++) {
            const char *m = gguf_get_arr_str(ctx, k_mrg, i);
            const char *sp = strchr(m, ' ');
            if (!sp || !sp[1]) continue;
            size_t la = (size_t)(sp - m), lb = strlen(sp + 1);
            const char *parts[3][2] = { { m, "" }, { sp + 1, "" }, { m, sp + 1 } };
            size_t lens[3][2] = { { la, 0 }, { lb, 0 }, { la, lb } };
            for (int c = 0; c < 3; c++) {
                uint64_t h = fnv1a_2(parts[c][0], lens[c][0], parts[c][1], lens[c][1]);
                for (size_t slot = (size_t)(h & (UHT_SZ - 1)); uht_h[slot]; slot = (slot + 1) & (UHT_SZ - 1)) {
                    if (uht_h[slot] != h) continue;
                    const char *ut = gguf_get_arr_str(ctx, k_tok, (size_t)uht_id[slot]);
                    if (strlen(ut) == lens[c][0] + lens[c][1] &&
                        !memcmp(ut, parts[c][0], lens[c][0]) &&
                        !memcmp(ut + lens[c][0], parts[c][1], lens[c][1])) {
                        conflicts++;
                        if (!first_tok) first_tok = ut;
                        break;
                    }
                }
            }
        }
    }
    if (conflicts > 0)
        alert(st, "tokenizer", "tokenizer conflict: %zu UNUSED BPE token(s) reachable via merges/chars (e.g. '%s')",
              conflicts, first_tok ? first_tok : "?");
}

/* --- Template Hashing, Raw Metadata Audit & File Scanner --- */

static int hex_eq_ci(const char *a, const char *b) {
    for (int i = 0; i < 64; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    return a[64] == '\0' && b[64] == '\0';
}

static void record_template_hash(struct scan_state *st, const char *k, const char hex[65]) {
    if (st->n_hashes < MAX_HASHES) {
        snprintf(st->hashes[st->n_hashes].key, sizeof(st->hashes[0].key), "%s", k);
        memcpy(st->hashes[st->n_hashes].hex, hex, 65);
        st->n_hashes++;
    }
    if (st->opt->print_hashes && !st->opt->json)
        printf("[HASH] %s: %s sha256=%s\n", st->path, k, hex);
    if (st->opt->n_pins > 0) {
        int matched = 0;
        for (int i = 0; i < st->opt->n_pins; i++)
            if (hex_eq_ci(hex, st->opt->pins[i])) { matched = 1; break; }
        if (!matched) alert(st, "pin", "unpinned template %s (sha256=%s)", k, hex);
    }
}

static void process_raw_str(struct scan_state *st, FILE *f, const char *k,
                            uint64_t vlen, size_t clen, uint64_t fsz, int check_nul, int do_hash) {
    static char tmp[MAX_META_BYTES + 1];
    struct sha256_ctx hctx;
    if (do_hash) sha256_init(&hctx);

    if (check_nul) {
        size_t rd = vlen < MAX_META_BYTES ? (size_t)vlen : MAX_META_BYTES;
        if (fread(tmp, 1, rd, f) != rd) { alert(st, "format", "read error in %s", k); return; }
        if (do_hash) sha256_update(&hctx, tmp, rd);
        const char *m = magic_scan((const uint8_t *)tmp, rd);
        if (m) alert(st, is_prompt_key(k) ? "template" : "metadata", "%s contains %s signature", k, m);
        size_t lim = is_prompt_key(k) ? MAX_TEMPLATE_BYTES : MAX_META_BYTES;
        if (!is_vocab_key(k) && vlen > lim && clen <= lim)
            alert(st, is_prompt_key(k) ? "template" : "metadata", "oversized string %s (%" PRIu64 " bytes)", k, vlen);
        for (size_t b = 0; b < rd; b++) if (!tmp[b]) tmp[b] = ' ';
        tmp[rd] = '\0';
        if (clen + 1 < rd) scan_str(st, k, tmp + clen + 1);
        uint64_t rem = vlen - rd;
        if (do_hash) {
            uint8_t chunk[4096];
            while (rem > 0) {
                size_t w = rem < sizeof(chunk) ? (size_t)rem : sizeof(chunk);
                if (fread(chunk, 1, w, f) != w) { alert(st, "format", "read error in %s", k); return; }
                sha256_update(&hctx, chunk, w);
                rem -= w;
            }
        } else if (rem > 0) {
            if (rem > fsz || fseeko(f, (off_t)rem, SEEK_CUR) != 0) {
                alert(st, "format", "seek error in %s", k);
                return;
            }
        }
    } else if (do_hash) {
        uint8_t chunk[4096];
        uint64_t rem = vlen;
        while (rem > 0) {
            size_t w = rem < sizeof(chunk) ? (size_t)rem : sizeof(chunk);
            if (fread(chunk, 1, w, f) != w) { alert(st, "format", "read error in %s", k); return; }
            sha256_update(&hctx, chunk, w);
            rem -= w;
        }
    } else if (fseeko(f, (off_t)vlen, SEEK_CUR) != 0) {
        alert(st, "format", "seek error in %s", k);
        return;
    }

    if (do_hash) {
        char hex[65];
        sha256_final_hex(&hctx, hex);
        record_template_hash(st, k, hex);
    }
}

static void audit_raw_meta(struct scan_state *st, FILE *f, const struct gguf_context *ctx,
                           uint64_t fsz, uint64_t *meta_end) {
    if (fseeko(f, 24, SEEK_SET) != 0) { alert(st, "format", "failed to seek GGUF metadata"); return; }

    for (int64_t i = 0, n_kv = gguf_get_n_kv(ctx); i < n_kv; i++) {
        uint64_t klen = 0, vlen = 0, an = 0;
        uint32_t type = 0, atype = 0;
        const char *k = gguf_get_key(ctx, i);
        int vocab = is_vocab_key(k);
        if (fread(&klen, 8, 1, f) != 1 || klen > fsz || fseeko(f, (off_t)klen, SEEK_CUR) != 0 ||
            fread(&type, 4, 1, f) != 1) {
            alert(st, "format", "truncated raw KV header at %s", k);
            return;
        }

        if (type == GGUF_TYPE_STRING) {
            if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz) { alert(st, "format", "truncated string %s", k); return; }
            size_t clen = strlen(gguf_get_val_str(ctx, i));
            int has_nul = (vlen != clen);
            int do_hash = is_prompt_key(k) && (st->opt->print_hashes || st->opt->n_pins > 0 || st->opt->json);
            if (has_nul) alert(st, "metadata", "embedded NUL byte in %s (%" PRIu64 " bytes, C-len %zu)", k, vlen, clen);
            process_raw_str(st, f, k, vlen, clen, fsz, has_nul, do_hash);
        } else if (type == GGUF_TYPE_ARRAY) {
            if (fread(&atype, 4, 1, f) != 1 || fread(&an, 8, 1, f) != 1) {
                alert(st, "format", "truncated array header at %s", k);
                return;
            }
            if (atype == GGUF_TYPE_STRING) {
                for (uint64_t j = 0; j < an; j++) {
                    if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz) {
                        alert(st, "format", "truncated string array %s", k);
                        return;
                    }
                    size_t clen = strlen(gguf_get_arr_str(ctx, i, (size_t)j));
                    int has_nul = (vlen != clen && (!vocab || vlen > 1));
                    if (has_nul) alert(st, "metadata", "embedded NUL byte in %s[%" PRIu64 "] (%" PRIu64 " bytes)", k, j, vlen);
                    process_raw_str(st, f, k, vlen, clen, fsz, has_nul && !vocab, 0);
                }
            } else {
                size_t es = elem_size((enum gguf_type)atype);
                if (!es || an > fsz / es || fseeko(f, (off_t)(an * es), SEEK_CUR) != 0) {
                    alert(st, "format", "seek error in array %s", k);
                    return;
                }
            }
        } else {
            size_t es = elem_size((enum gguf_type)type);
            if (!es || fseeko(f, (off_t)es, SEEK_CUR) != 0) {
                alert(st, "format", "seek error in scalar %s", k);
                return;
            }
        }
    }

    for (int64_t i = 0, nt = gguf_get_n_tensors(ctx); i < nt; i++) {
        uint64_t nlen = 0;
        uint32_t ndims = 0;
        if (fread(&nlen, 8, 1, f) != 1 || nlen > fsz || fseeko(f, (off_t)nlen, SEEK_CUR) != 0 ||
            fread(&ndims, 4, 1, f) != 1 || ndims > GGML_MAX_DIMS ||
            fseeko(f, (off_t)((uint64_t)ndims * 8u + 12u), SEEK_CUR) != 0) {
            alert(st, "format", "truncated tensor table at %" PRId64, i);
            return;
        }
    }

    off_t pos = ftello(f);
    if (pos < 0) { alert(st, "format", "ftello failed after metadata"); return; }
    *meta_end = (uint64_t)pos;
}

static int gguf_get_uint_kv(const struct gguf_context *ctx, int64_t kid, uint64_t *out) {
    if (kid < 0) return 0;
    switch (gguf_get_kv_type(ctx, kid)) {
        case GGUF_TYPE_UINT8:  *out = gguf_get_val_u8(ctx, kid);  return 1;
        case GGUF_TYPE_UINT16: *out = gguf_get_val_u16(ctx, kid); return 1;
        case GGUF_TYPE_UINT32: *out = gguf_get_val_u32(ctx, kid); return 1;
        case GGUF_TYPE_UINT64: *out = gguf_get_val_u64(ctx, kid); return 1;
        case GGUF_TYPE_INT8:   { int8_t  v = gguf_get_val_i8(ctx, kid);  if (v < 0) return 0; *out = (uint64_t)v; return 1; }
        case GGUF_TYPE_INT16:  { int16_t v = gguf_get_val_i16(ctx, kid); if (v < 0) return 0; *out = (uint64_t)v; return 1; }
        case GGUF_TYPE_INT32:  { int32_t v = gguf_get_val_i32(ctx, kid); if (v < 0) return 0; *out = (uint64_t)v; return 1; }
        case GGUF_TYPE_INT64:  { int64_t v = gguf_get_val_i64(ctx, kid); if (v < 0) return 0; *out = (uint64_t)v; return 1; }
        default: return 0;
    }
}

struct cb_reader {
    FILE *f;
    uint64_t off;
};

static size_t file_read_cb(void *ud, void *out, uint64_t off, size_t len) {
    struct cb_reader *r = (struct cb_reader *)ud;
    if (r->off != off) {
        if (off > (uint64_t)INT64_MAX || fseeko(r->f, (off_t)off, SEEK_SET) != 0) return 0;
        r->off = off;
    }
    size_t got = fread(out, 1, len, r->f);
    r->off += got;
    return got;
}

static int scan_file(const char *path, const struct scan_opts *opt) {
    struct scan_state s = { .opt = opt, .path = path, .alerts = 0, .n_hashes = 0 };
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (opt->json) {
            fputs("{\"file\":", stdout); json_str(path);
            fputs(",\"status\":\"error\",\"error\":", stdout); json_str(strerror(errno));
            fputs(",\"alerts\":[],\"hashes\":{}}", stdout);
        } else {
            perror(path);
        }
        return -1;
    }
    struct stat st;
    int fs_err = fstat(fileno(f), &st);
    if (fs_err != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        const char *err = (fs_err != 0) ? strerror(errno) : "not a regular file";
        if (opt->json) {
            fputs("{\"file\":", stdout); json_str(path);
            fputs(",\"status\":\"error\",\"error\":", stdout); json_str(err);
            fputs(",\"alerts\":[],\"hashes\":{}}", stdout);
        } else {
            fprintf(stderr, "%s: %s\n", path, err);
        }
        fclose(f);
        return -1;
    }
    uint64_t fsz = (uint64_t)st.st_size;

    if (opt->json) {
        fputs("{\"file\":", stdout); json_str(path); fputs(",\"alerts\":[", stdout);
    }

    struct cb_reader rdr = { .f = f, .off = 0 };
    uint64_t cap = fsz < MAX_HEADER_BYTES ? fsz : MAX_HEADER_BYTES;
    struct gguf_init_params p = { .no_alloc = true, .ctx = NULL };
    struct gguf_context *ctx = gguf_init_from_callback(file_read_cb, &rdr, 0, cap, p);
    if (!ctx) {
        alert(&s, "format", fsz > MAX_HEADER_BYTES
              ? "malformed, oversized metadata (>64 MiB), or invalid GGUF"
              : "malformed or invalid GGUF");
        fclose(f);
        if (opt->json) fputs("],\"status\":\"alert\",\"hashes\":{}}", stdout);
        return 1;
    }

    uint64_t align = gguf_get_alignment(ctx);
    if (align == 0 || (align & (align - 1)) != 0 || align > MAX_ALIGN)
        alert(&s, "format", "abnormal alignment (%" PRIu64 " bytes)", align);

    uint64_t split_no = 0;
    int is_secondary_shard = gguf_get_uint_kv(ctx, gguf_find_key(ctx, "split.no"), &split_no) && split_no > 0;
    int is_mmproj = (gguf_find_key(ctx, "clip.projector_type") >= 0);
    {
        int64_t kt = gguf_find_key(ctx, "general.type");
        if (kt >= 0 && gguf_get_kv_type(ctx, kt) == GGUF_TYPE_STRING &&
            !strcmp(gguf_get_val_str(ctx, kt), "mmproj"))
            is_mmproj = 1;
        int64_t ka = gguf_find_key(ctx, "general.architecture");
        if (ka >= 0 && gguf_get_kv_type(ctx, ka) == GGUF_TYPE_STRING &&
            !strcmp(gguf_get_val_str(ctx, ka), "clip"))
            is_mmproj = 1;
    }

    for (int64_t i = 0, n_kv = gguf_get_n_kv(ctx); i < n_kv; i++) {
        const char *k = gguf_get_key(ctx, i);
        enum gguf_type t = gguf_get_kv_type(ctx, i);
        if (is_prompt_key(k)) {
            if (is_secondary_shard)
                alert(&s, "template", "unexpected %s in secondary split shard (split.no=%" PRIu64 ")", k, split_no);
            if (is_mmproj)
                alert(&s, "template", "unexpected %s in mmproj/clip projector file", k);
        }
        if (t == GGUF_TYPE_STRING) {
            scan_str(&s, k, gguf_get_val_str(ctx, i));
        } else if (t == GGUF_TYPE_ARRAY) {
            enum gguf_type at = gguf_get_arr_type(ctx, i);
            size_t n = gguf_get_arr_n(ctx, i);
            int vocab = is_vocab_key(k);
            if (at == GGUF_TYPE_STRING) {
                uint64_t total_len = 0;
                for (size_t j = 0; j < n; j++) {
                    const char *str = gguf_get_arr_str(ctx, i, j);
                    size_t sl = strlen(str);
                    total_len += sl;
                    if (!vocab) scan_str(&s, k, str);
                    else if (sl > MAX_TOKEN_LEN)
                        alert(&s, "tokenizer", "oversized token %s[%zu] (%zu bytes)", k, j, sl);
                }
                if (!vocab && total_len > MAX_META_BYTES)
                    alert(&s, "metadata", "oversized string array %s (%" PRIu64 " bytes)", k, total_len);
            } else {
                size_t es = elem_size(at);
                if (!es || n > SIZE_MAX / es) {
                    alert(&s, "format", "invalid/overflow array %s", k);
                } else {
                    size_t nb = n * es;
                    const uint8_t *raw = (const uint8_t *)gguf_get_arr_data(ctx, i);
                    if (!vocab && nb > MAX_META_BYTES)
                        alert(&s, "metadata", "oversized array %s (%zu bytes)", k, nb);
                    const char *m = (raw && nb > 0) ? magic_scan(raw, nb) : NULL;
                    if (m) alert(&s, "metadata", "embedded %s in %s", m, k);
                }
            }
        }
    }

    check_unused_tokens(&s, ctx);

    uint64_t data_off = gguf_get_data_offset(ctx), meta_end = data_off;
    audit_raw_meta(&s, f, ctx, fsz, &meta_end);
    if (data_off > meta_end && data_off <= fsz)
        check_gap(&s, f, meta_end, data_off - meta_end, "header padding");

    uint64_t raw_end = data_off;
    int overflow = 0;
    for (int64_t i = 0, nt = gguf_get_n_tensors(ctx); i < nt; i++) {
        uint64_t off = gguf_get_tensor_offset(ctx, i), sz = gguf_get_tensor_size(ctx, i);
        if (off > UINT64_MAX - data_off || sz > UINT64_MAX - data_off - off) { overflow = 1; break; }
        uint64_t start = data_off + off, end = start + sz;
        if (end > raw_end) raw_end = end;
        if (!opt->fast && end <= fsz)
            scan_tensor_weights(&s, f, gguf_get_tensor_name(ctx, i), gguf_get_tensor_type(ctx, i), start, sz);
        if (i + 1 < nt) {
            uint64_t noff = gguf_get_tensor_offset(ctx, i + 1);
            if (noff <= UINT64_MAX - data_off && data_off + noff > end && data_off + noff <= fsz)
                check_gap(&s, f, end, data_off + noff - end, "inter-tensor padding");
        }
    }
    uint64_t pad_end = (align > 0 && raw_end <= UINT64_MAX - (align - 1))
                       ? (raw_end + align - 1) & ~(align - 1) : raw_end;

    if (overflow || fsz < raw_end) {
        alert(&s, "format", "truncated tensor data (%" PRIu64 " < %" PRIu64 ")", fsz, raw_end);
    } else if (fsz > pad_end) {
        uint8_t tail[4096];
        uint64_t pos = pad_end, nz_pos = pad_end;
        int found_nz = 0;
        uint64_t scan_lim = fsz - raw_end < MAX_META_BYTES ? fsz : raw_end + MAX_META_BYTES;
        if (fseeko(f, (off_t)raw_end, SEEK_SET) == 0) {
            for (uint64_t cur = raw_end; cur < scan_lim && !found_nz; ) {
                size_t want = (scan_lim - cur < sizeof(tail)) ? (size_t)(scan_lim - cur) : sizeof(tail);
                size_t g = fread(tail, 1, want, f);
                if (!g) break;
                for (size_t i = 0; i < g; i++)
                    if (tail[i]) { nz_pos = cur + i; found_nz = 1; break; }
                cur += g;
            }
        }
        if (found_nz && nz_pos < pad_end) pos = nz_pos;
        size_t nr = (fseeko(f, (off_t)(found_nz ? nz_pos : pos), SEEK_SET) == 0)
                    ? fread(tail, 1, sizeof(tail), f) : 0;
        const char *m = magic_scan(tail, nr);
        if (!m) m = syscall_stub_scan(tail, nr);
        alert(&s, "tail", "%" PRIu64 " trailing bytes at 0x%" PRIx64 "%s%s%s",
              fsz - pos, pos, m ? " (" : "", m ? m : "", m ? ")" : "");
    } else if (fsz > raw_end) {
        check_gap(&s, f, raw_end, fsz - raw_end, "final padding");
    }

    gguf_free(ctx);
    fclose(f);

    if (opt->json) {
        printf("],\"status\":\"%s\",\"hashes\":{", s.alerts ? "alert" : "ok");
        for (int i = 0; i < s.n_hashes; i++) {
            if (i > 0) putchar(',');
            json_str(s.hashes[i].key);
            putchar(':');
            json_str(s.hashes[i].hex);
        }
        fputs("}}", stdout);
    } else if (!s.alerts && !opt->quiet) {
        printf("[OK] %s\n", path);
    }
    return s.alerts > 0 ? 1 : 0;
}

/* --- Active CDR Sanitizer (--sanitize <out.gguf> [--replace-template <file.jinja>]) --- */

static int strip_embedded_nuls(FILE *f, struct gguf_context *ctx, uint64_t fsz,
                               char *scratch, size_t scratch_cap) {
    char dirty[32][256];
    int n_dirty = 0;
    if (fseeko(f, 24, SEEK_SET) != 0) return 0;
    for (int64_t i = 0, n_kv = gguf_get_n_kv(ctx); i < n_kv; i++) {
        uint64_t klen = 0, vlen = 0, an = 0;
        uint32_t type = 0, atype = 0;
        const char *k = gguf_get_key(ctx, i);
        if (fread(&klen, 8, 1, f) != 1 || klen > fsz || fseeko(f, (off_t)klen, SEEK_CUR) != 0 ||
            fread(&type, 4, 1, f) != 1)
            break;
        if (type == GGUF_TYPE_STRING) {
            if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz || fseeko(f, (off_t)vlen, SEEK_CUR) != 0) break;
            size_t clen = strlen(gguf_get_val_str(ctx, i));
            if (vlen != clen && n_dirty < 32 && strlen(k) < sizeof(dirty[0])) {
                snprintf(dirty[n_dirty++], sizeof(dirty[0]), "%s", k);
            }
        } else if (type == GGUF_TYPE_ARRAY) {
            if (fread(&atype, 4, 1, f) != 1 || fread(&an, 8, 1, f) != 1) break;
            if (atype == GGUF_TYPE_STRING) {
                for (uint64_t j = 0; j < an; j++)
                    if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz || fseeko(f, (off_t)vlen, SEEK_CUR) != 0)
                        goto done_walk;
            } else {
                size_t es = elem_size((enum gguf_type)atype);
                if (!es || an > fsz / es || fseeko(f, (off_t)(an * es), SEEK_CUR) != 0) break;
            }
        } else {
            size_t es = elem_size((enum gguf_type)type);
            if (!es || fseeko(f, (off_t)es, SEEK_CUR) != 0) break;
        }
    }
done_walk:;
    int cleaned = 0;
    for (int d = 0; d < n_dirty; d++) {
        int64_t kid = gguf_find_key(ctx, dirty[d]);
        if (kid < 0) continue;
        const char *v = gguf_get_val_str(ctx, kid);
        size_t vl = strlen(v);
        if (vl >= scratch_cap) continue;
        memcpy(scratch, v, vl + 1);
        gguf_set_val_str(ctx, dirty[d], scratch);
        cleaned++;
    }
    return cleaned;
}

static int sanitize_file(const char *in_path, const char *out_path, const char *tpl_path) {
    static char rep_tpl[MAX_TEMPLATE_BYTES + 1];
    static uint8_t io_buf[65536];
    static const uint8_t zeros[4096] = {0};
    static unsigned long tmp_seq = 0;

    if (!strcmp(in_path, out_path)) {
        fprintf(stderr, "error: --sanitize output must differ from input file\n");
        return 2;
    }

    FILE *in_f = fopen(in_path, "rb");
    if (!in_f) { perror(in_path); return 2; }
    struct stat ist, ost;
    if (fstat(fileno(in_f), &ist) != 0 || !S_ISREG(ist.st_mode) || ist.st_size < 0) {
        fprintf(stderr, "%s: not a regular file\n", in_path);
        fclose(in_f);
        return 2;
    }
    if (stat(out_path, &ost) == 0) {
        if (S_ISDIR(ost.st_mode)) {
            fprintf(stderr, "error: --sanitize output is a directory: %s\n", out_path);
            fclose(in_f);
            return 2;
        }
        if (ost.st_dev == ist.st_dev && ost.st_ino == ist.st_ino) {
            fprintf(stderr, "error: --sanitize output resolves to the same file as input\n");
            fclose(in_f);
            return 2;
        }
    }
    uint64_t fsz = (uint64_t)ist.st_size;

    struct cb_reader rdr = { .f = in_f, .off = 0 };
    uint64_t cap = fsz < MAX_HEADER_BYTES ? fsz : MAX_HEADER_BYTES;
    struct gguf_init_params p = { .no_alloc = true, .ctx = NULL };
    struct gguf_context *ctx = gguf_init_from_callback(file_read_cb, &rdr, 0, cap, p);
    if (!ctx) {
        fprintf(stderr, "%s: cannot sanitize malformed or >64 MiB metadata GGUF\n", in_path);
        fclose(in_f);
        return 1;
    }

    uint64_t align = gguf_get_alignment(ctx);
    if (align == 0 || (align & (align - 1)) != 0 || align > MAX_ALIGN) {
        fprintf(stderr, "%s: refusing to sanitize abnormal alignment (%" PRIu64 ")\n", in_path, align);
        gguf_free(ctx); fclose(in_f);
        return 1;
    }

    uint64_t in_data_off = gguf_get_data_offset(ctx), raw_end = in_data_off;
    int64_t nt = gguf_get_n_tensors(ctx);
    for (int64_t i = 0; i < nt; i++) {
        uint64_t off = gguf_get_tensor_offset(ctx, i), sz = gguf_get_tensor_size(ctx, i);
        if (off > UINT64_MAX - in_data_off || sz > UINT64_MAX - in_data_off - off || in_data_off + off + sz > fsz) {
            fprintf(stderr, "%s: refusing to sanitize truncated tensor %" PRId64 "\n", in_path, i);
            gguf_free(ctx); fclose(in_f);
            return 1;
        }
        if (in_data_off + off + sz > raw_end) raw_end = in_data_off + off + sz;
    }
    uint64_t pad_end = (raw_end <= UINT64_MAX - (align - 1)) ? (raw_end + align - 1) & ~(align - 1) : raw_end;
    uint64_t stripped_tail = fsz > pad_end ? fsz - pad_end : 0;

    /* Truncate any embedded NUL payloads inside GGUF_TYPE_STRING KVs before rewriting */
    int cleaned_nuls = strip_embedded_nuls(in_f, ctx, fsz, rep_tpl, sizeof(rep_tpl));

    /* Load replacement template and strip all existing prompt/template keys if requested */
    if (tpl_path) {
        FILE *tf = fopen(tpl_path, "rb");
        if (!tf) { perror(tpl_path); gguf_free(ctx); fclose(in_f); return 2; }
        size_t tn = fread(rep_tpl, 1, MAX_TEMPLATE_BYTES + 1, tf);
        int ferr = ferror(tf);
        fclose(tf);
        if (ferr || tn > MAX_TEMPLATE_BYTES) {
            fprintf(stderr, "%s: template read error or exceeds %u bytes\n", tpl_path, MAX_TEMPLATE_BYTES);
            gguf_free(ctx); fclose(in_f);
            return 2;
        }
        if (memchr(rep_tpl, '\0', tn) != NULL) {
            fprintf(stderr, "%s: replacement template contains embedded NUL byte\n", tpl_path);
            gguf_free(ctx); fclose(in_f);
            return 2;
        }
        rep_tpl[tn] = '\0';

        for (int64_t i = gguf_get_n_kv(ctx) - 1; i >= 0; i--) {
            const char *k = gguf_get_key(ctx, i);
            if (is_prompt_key(k)) {
                char kcopy[1024];
                if (strlen(k) >= sizeof(kcopy)) {
                    fprintf(stderr, "%s: refusing to sanitize oversized prompt key\n", in_path);
                    gguf_free(ctx); fclose(in_f);
                    return 1;
                }
                snprintf(kcopy, sizeof(kcopy), "%s", k);
                gguf_remove_key(ctx, kcopy);
            }
        }
        gguf_set_val_str(ctx, "tokenizer.chat_template", rep_tpl);
    }

    /* Write atomically to a sibling temp file (O_CREAT|O_EXCL) and rename() on success */
    char tmp_path[4096];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.gguf_scan.%ld.%lu.tmp",
                      out_path, (long)getpid(), ++tmp_seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
        fprintf(stderr, "%s: output path too long for atomic temp file\n", out_path);
        gguf_free(ctx); fclose(in_f);
        return 2;
    }
    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) { perror(tmp_path); gguf_free(ctx); fclose(in_f); return 2; }
    FILE *out_f = fdopen(out_fd, "wb");
    if (!out_f) { perror(tmp_path); close(out_fd); unlink(tmp_path); gguf_free(ctx); fclose(in_f); return 2; }

    if (!gguf_write_to_file_ptr(ctx, out_f, true)) {
        fprintf(stderr, "%s: failed to write sanitized GGUF metadata\n", out_path);
        fclose(out_f); unlink(tmp_path); gguf_free(ctx); fclose(in_f);
        return 2;
    }

    uint64_t zeroed_blocks = 0;
    int io_fail = 0;
    for (int64_t i = 0; i < nt && !io_fail; i++) {
        uint64_t src_off = in_data_off + gguf_get_tensor_offset(ctx, i);
        uint64_t sz = gguf_get_tensor_size(ctx, i);
        enum ggml_type ttype = gguf_get_tensor_type(ctx, i);
        struct qblock_desc qd;
        int is_quant = get_qblock_desc(ttype, &qd) && sz >= qd.blk_sz && (sz % qd.blk_sz) == 0;
        if (src_off > (uint64_t)INT64_MAX || fseeko(in_f, (off_t)src_off, SEEK_SET) != 0) { io_fail = 1; break; }

        size_t chunk_sz = is_quant ? (sizeof(io_buf) / qd.blk_sz) * qd.blk_sz : sizeof(io_buf);
        uint64_t rem = sz;
        while (rem > 0) {
            size_t want = rem < chunk_sz ? (size_t)rem : chunk_sz;
            if (fread(io_buf, 1, want, in_f) != want) { io_fail = 1; break; }
            if (is_quant) {
                for (size_t off = 0; off < want; off += qd.blk_sz) {
                    uint8_t *blk = io_buf + off;
                    int is_zero = 0;
                    if (qd.d_f32) {
                        uint32_t d = (uint32_t)blk[qd.d_off] | ((uint32_t)blk[qd.d_off+1] << 8) |
                                     ((uint32_t)blk[qd.d_off+2] << 16) | ((uint32_t)blk[qd.d_off+3] << 24);
                        is_zero = ((d & 0x7fffffffu) == 0);
                    } else {
                        uint16_t d = (uint16_t)blk[qd.d_off] | ((uint16_t)blk[qd.d_off+1] << 8);
                        is_zero = ((d & 0x7fffu) == 0);
                    }
                    if (!is_zero) continue;
                    uint8_t *pay = blk + qd.pay_off;
                    int dirty = (!qd.d_f32 && blk[qd.d_off + 1] == 0x80u) ||
                                (qd.d_f32 && blk[qd.d_off + 3] == 0x80u);
                    for (size_t j = 0; !dirty && j < qd.pay_len; j++) if (pay[j]) dirty = 1;
                    if (dirty) {
                        memset(blk + qd.d_off, 0, qd.d_f32 ? 4 : 2);
                        memset(pay, 0, qd.pay_len);
                        zeroed_blocks++;
                    }
                }
            }
            if (fwrite(io_buf, 1, want, out_f) != want) { io_fail = 1; break; }
            rem -= want;
        }
        uint64_t pad = (align - (sz % align)) % align;
        while (pad > 0 && !io_fail) {
            size_t pw = pad < sizeof(zeros) ? (size_t)pad : sizeof(zeros);
            if (fwrite(zeros, 1, pw, out_f) != pw) { io_fail = 1; break; }
            pad -= pw;
        }
    }

    if (fflush(out_f) != 0) io_fail = 1;
    if (fclose(out_f) != 0) io_fail = 1;
    gguf_free(ctx);
    fclose(in_f);
    if (io_fail) {
        unlink(tmp_path);
        fprintf(stderr, "%s: I/O error while writing sanitized file\n", out_path);
        return 2;
    }
    if (rename(tmp_path, out_path) != 0) {
        perror(out_path);
        unlink(tmp_path);
        return 2;
    }

    printf("[SANITIZED] %s -> %s (stripped %" PRIu64 " trailing bytes, zeroed %" PRIu64 " zero-scale blocks",
           in_path, out_path, stripped_tail, zeroed_blocks);
    if (cleaned_nuls) printf(", cleaned %d NUL-smuggled strings", cleaned_nuls);
    if (tpl_path) fputs(", replaced chat_template", stdout);
    fputs(")\n", stdout);

    /* Fast post-sanitize verification so un-remediated metadata/template alerts are never silent */
    struct scan_opts vopt = { 0 };
    vopt.fast = 1;
    vopt.quiet = 1;
    int vrc = scan_file(out_path, &vopt);
    if (vrc < 0) return 2;
    if (vrc > 0) {
        fprintf(stderr, "[WARN] %s: remaining metadata/template alerts detected after sanitize "
                        "(pass --replace-template <file.jinja> if chat_template is flagged)\n", out_path);
        return 1;
    }
    return 0;
}

#ifndef GGUF_SCAN_NO_MAIN

/* --- Recursive Cache Walker (-r) with Inode Deduplication --- */

enum { SEEN_SZ = 16384 };
static dev_t seen_dev[SEEN_SZ];
static ino_t seen_ino[SEEN_SZ];
static uint8_t seen_used[SEEN_SZ];

static int mark_inode_seen(dev_t dev, ino_t ino) {
    uint64_t h = ((uint64_t)dev * 11400714819323198485ull) ^ ((uint64_t)ino * 14029467366897019727ull);
    for (size_t i = 0; i < SEEN_SZ; i++) {
        size_t slot = (size_t)((h + i) & (SEEN_SZ - 1));
        if (!seen_used[slot]) {
            seen_used[slot] = 1; seen_dev[slot] = dev; seen_ino[slot] = ino;
            return 0;
        }
        if (seen_dev[slot] == dev && seen_ino[slot] == ino) return 1;
    }
    return 0;
}

static int is_gguf_candidate(const char *path, off_t fsz) {
    size_t len = strlen(path);
    if (len >= 5 && tolower((unsigned char)path[len-5]) == '.' &&
        tolower((unsigned char)path[len-4]) == 'g' && tolower((unsigned char)path[len-3]) == 'g' &&
        tolower((unsigned char)path[len-2]) == 'u' && tolower((unsigned char)path[len-1]) == 'f')
        return 1;
    if (fsz < 24) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char hdr[4];
    int ok = (fread(hdr, 1, 4, f) == 4 && !memcmp(hdr, "GGUF", 4));
    fclose(f);
    return ok;
}

static void scan_entry(const char *path, const struct scan_opts *opt, int *rc, int *emitted) {
    if (opt->json && *emitted > 0) fputs(",\n", stdout);
    (*emitted)++;
    int r = scan_file(path, opt);
    if (r < 0) *rc = 2;
    else if (r > 0 && *rc == 0) *rc = 1;
}

static void walk_dir(const char *dir, const struct scan_opts *opt, int *rc, int *emitted, int depth) {
    if (depth > 32) return;
    DIR *dp = opendir(dir);
    if (!dp) { perror(dir); *rc = 2; return; }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char child[4096];
        size_t dl = strlen(dir);
        int n = (dl > 0 && dir[dl - 1] == '/')
                ? snprintf(child, sizeof(child), "%s%s", dir, de->d_name)
                : snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) continue;

        struct stat lst, st;
        if (lstat(child, &lst) != 0) continue;
        if (S_ISDIR(lst.st_mode)) {
            walk_dir(child, opt, rc, emitted, depth + 1);
            continue;
        }
        if (S_ISLNK(lst.st_mode)) {
            if (stat(child, &st) != 0 || !S_ISREG(st.st_mode)) continue; /* skip symlinked dirs */
        } else if (S_ISREG(lst.st_mode)) {
            st = lst;
        } else {
            continue;
        }
        if (!is_gguf_candidate(child, st.st_size)) continue;
        if (mark_inode_seen(st.st_dev, st.st_ino)) continue;
        scan_entry(child, opt, rc, emitted);
    }
    closedir(dp);
}

static int is_sha256_hex(const char *s) {
    for (int i = 0; i < 64; i++) if (!isxdigit((unsigned char)s[i])) return 0;
    return s[64] == '\0';
}

static int load_pin_file(const char *path, struct scan_opts *opt,
                         char store[MAX_PINS][65], int *store_used) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    char line[512];
    int lno = 0, loaded = 0;
    while (fgets(line, sizeof(line), f)) {
        lno++;
        const char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p || *p == '#') continue;
        const char *s = p;
        while (*p && !isspace((unsigned char)*p) && *p != '#') p++;
        size_t len = (size_t)(p - s);
        char tok[65];
        if (len != 64) {
            fprintf(stderr, "%s:%d: invalid SHA-256 pin entry\n", path, lno);
            fclose(f);
            return -1;
        }
        memcpy(tok, s, 64);
        tok[64] = '\0';
        if (!is_sha256_hex(tok)) {
            fprintf(stderr, "%s:%d: invalid SHA-256 pin hex: %s\n", path, lno, tok);
            fclose(f);
            return -1;
        }
        if (opt->n_pins >= MAX_PINS || *store_used >= MAX_PINS) {
            fprintf(stderr, "%s:%d: too many --pin entries (max %d)\n", path, lno, MAX_PINS);
            fclose(f);
            return -1;
        }
        memcpy(store[*store_used], tok, 65);
        opt->pins[opt->n_pins++] = store[*store_used];
        (*store_used)++;
        loaded++;
    }
    int ferr = ferror(f);
    fclose(f);
    if (ferr || loaded == 0) {
        fprintf(stderr, "%s: %s\n", path, ferr ? "read error" : "no SHA-256 pins found");
        return -1;
    }
    return 0;
}

static void usage(FILE *out, const char *prog) {
    fprintf(out,
        "gguf_scan %s — GGUF trojan-horse inspector & active CDR sanitizer\n"
        "usage: %s [-j|--json] [-H|--hash] [-f|--fast] [-r|--recursive] [-q|--quiet]\n"
        "          [-p|--pin <sha256>]... [-P|--pin-file <file>]... [--] <path> [...]\n"
        "       %s -s|--sanitize <out.gguf> [-T|--replace-template <file.jinja>] <in.gguf>\n"
        "       %s -h|--help | -V|--version\n",
        GGUF_SCAN_VERSION, prog, prog, prog);
}

int main(int argc, char **argv) {
    static char pin_store[MAX_PINS][65];
    int pin_store_used = 0;
    struct scan_opts opt = { 0 };
    int first_file = 1;
    while (first_file < argc && argv[first_file][0] == '-') {
        const char *a = argv[first_file];
        if (!strcmp(a, "--")) { first_file++; break; }
        else if (!strcmp(a, "--help") || !strcmp(a, "-h")) { usage(stdout, argv[0]); return 0; }
        else if (!strcmp(a, "--version") || !strcmp(a, "-V")) {
            printf("gguf_scan %s\n", GGUF_SCAN_VERSION);
            return 0;
        }
        else if (!strcmp(a, "--json") || !strcmp(a, "-j")) { opt.json = 1; first_file++; }
        else if (!strcmp(a, "--hash") || !strcmp(a, "-H")) { opt.print_hashes = 1; first_file++; }
        else if (!strcmp(a, "--fast") || !strcmp(a, "-f")) { opt.fast = 1; first_file++; }
        else if (!strcmp(a, "--recursive") || !strcmp(a, "-r")) { opt.recursive = 1; first_file++; }
        else if (!strcmp(a, "--quiet") || !strcmp(a, "-q")) { opt.quiet = 1; first_file++; }
        else if ((!strcmp(a, "--sanitize") || !strcmp(a, "-s")) && first_file + 1 < argc) {
            opt.sanitize_out = argv[++first_file];
            first_file++;
        } else if ((!strcmp(a, "--replace-template") || !strcmp(a, "-T")) && first_file + 1 < argc) {
            opt.replace_tpl = argv[++first_file];
            first_file++;
        } else if ((!strcmp(a, "--pin") || !strcmp(a, "-p")) && first_file + 1 < argc) {
            const char *h = argv[++first_file];
            if (!is_sha256_hex(h) || opt.n_pins >= MAX_PINS) {
                fprintf(stderr, "invalid or too many --pin SHA-256 values: %s\n", h);
                return 2;
            }
            opt.pins[opt.n_pins++] = h;
            first_file++;
        } else if ((!strcmp(a, "--pin-file") || !strcmp(a, "-P")) && first_file + 1 < argc) {
            if (load_pin_file(argv[++first_file], &opt, pin_store, &pin_store_used) != 0) return 2;
            first_file++;
        } else {
            usage(stderr, argv[0]);
            return 2;
        }
    }
    if (first_file >= argc) { usage(stderr, argv[0]); return 2; }
    if (opt.replace_tpl && !opt.sanitize_out) {
        fprintf(stderr, "error: --replace-template requires --sanitize <out.gguf>\n");
        return 2;
    }
    if (opt.sanitize_out) {
        if (opt.recursive || opt.json || opt.print_hashes || opt.fast || opt.quiet ||
            opt.n_pins > 0 || argc - first_file != 1) {
            fprintf(stderr, "error: --sanitize requires exactly one input file and cannot combine with scan flags\n");
            return 2;
        }
        return sanitize_file(argv[first_file], opt.sanitize_out, opt.replace_tpl);
    }

    int rc = 0, emitted = 0;
    if (opt.json) fputs("[\n", stdout);
    for (int i = first_file; i < argc; i++) {
        struct stat st;
        if (opt.recursive && stat(argv[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            walk_dir(argv[i], &opt, &rc, &emitted, 0);
        } else {
            scan_entry(argv[i], &opt, &rc, &emitted);
        }
    }
    if (opt.json) fputs(emitted ? "\n]\n" : "]\n", stdout);
    return rc;
}
#endif
