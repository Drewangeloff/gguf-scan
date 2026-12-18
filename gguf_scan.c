/* gguf_scan.c — minimal C11 GGUF trojan-horse inspector using ggml's gguf.h */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "gguf.h"

#define MAX_ALIGN      4096u
#define MAX_META_BYTES 65536u
#define MAX_TOKEN_LEN  4096u

static int alert(const char *path, const char *fmt, ...) {
    va_list ap;
    printf("[ALERT] %s: ", path);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    return 1;
}

static int has_ci(const char *h, const char *n) {
    for (; *h; h++) {
        const char *a = h, *b = n;
        while (*b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) a++, b++;
        if (!*b) return 1;
    }
    return 0;
}

static const char *stealth_hit(const char *s) {
    for (const uint8_t *p = (const uint8_t *)s; *p; p++) {
        if (*p == 0x1b) return "ANSI escape";
        if (p[0] == 0xe2 && ((p[1] == 0x80 && p[2] >= 0xaa && p[2] <= 0xae) ||
                             (p[1] == 0x81 && p[2] >= 0xa6 && p[2] <= 0xa9)))
            return "Unicode bidi override";
        if (p[0] == 0xf3 && p[1] == 0xa0 && (p[2] == 0x80 || p[2] == 0x81) &&
            p[3] >= 0x80 && p[3] <= 0xbf)
            return "Unicode tag smuggling";
    }
    return NULL;
}

static const char *magic_name(const uint8_t *b, size_t n) {
    if (n >= 4 && !memcmp(b, "\x7f" "ELF", 4)) return "ELF";
    if (n >= 64 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t pe = (uint32_t)b[60] | ((uint32_t)b[61] << 8) |
                      ((uint32_t)b[62] << 16) | ((uint32_t)b[63] << 24);
        if (pe <= n - 4 && !memcmp(b + pe, "PE\0\0", 4)) return "PE/EXE";
    }
    if (n >= 4 && (!memcmp(b, "\xcf\xfa\xed\xfe", 4) || !memcmp(b, "\xfe\xed\xfa\xcf", 4) ||
                   !memcmp(b, "\xca\xfe\xba\xbe", 4))) return "Mach-O";
    if (n >= 4 && !memcmp(b, "PK\x03\x04", 4)) return "ZIP";
    if (n >= 3 && b[0] == 0x1f && b[1] == 0x8b && b[2] == 0x08) return "GZIP";
    if (n >= 4 && !memcmp(b, "\x28\xb5\x2f\xfd", 4)) return "ZSTD";
    if (n >= 3 && b[0] == '#' && b[1] == '!' && (b[2] == '/' || b[2] == ' ')) return "script";
    if (n >= 3 && b[0] == 0x80 && b[1] >= 2 && b[1] <= 5 &&
        (b[2] == 0x95 || b[2] == 'c' || b[2] == '(' || b[2] == ']' || b[2] == '}' ||
         b[2] == 'X' || b[2] == 0x8c)) return "Python pickle";
    return NULL;
}

static size_t elem_size(enum gguf_type t) {
    static const uint8_t sz[] = { 1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8 };
    return (unsigned)t < sizeof(sz) ? sz[t] : 0;
}

static int is_vocab_key(const char *k) {
    return !strcmp(k, "tokenizer.ggml.tokens") || !strcmp(k, "tokenizer.ggml.merges") ||
           !strcmp(k, "tokenizer.ggml.scores") || !strcmp(k, "tokenizer.ggml.token_type");
}

static int scan_str(const char *path, const char *key, const char *val) {
    static const char *const rce[] = {
        "__class__", "__subclasses__", "__globals__", "__builtins__",
        "__import__", "__mro__", "os.system", "subprocess", "popen(", ".popen", NULL
    };
    static const char *const tpl[] = {
        "|attr(", "\\x5f\\x5f", "cycler", "joiner", "lipsum",
        "powershell", "cmd.exe", "invoke-expression", "iex ", "curl ", "wget ",
        "bash ", "/bin/sh", "sh -c", "chmod +x", "mshta", "certutil",
        "base64 -d", "frombase64string", "eval(", "exec(", "python -c",
        "http://", "https://", NULL
    };
    int hits = 0;
    size_t len = strlen(val);
    const char *m = magic_name((const uint8_t *)val, len), *st = stealth_hit(val);
    if (m)  hits += alert(path, "%s starts with %s signature", key, m);
    if (st) hits += alert(path, "%s contains %s", key, st);
    for (int i = 0; rce[i]; i++)
        if (has_ci(val, rce[i])) hits += alert(path, "%s matches SSTI/RCE '%s'", key, rce[i]);
    if (has_ci(key, "chat_template"))
        for (int i = 0; tpl[i]; i++)
            if (has_ci(val, tpl[i])) hits += alert(path, "%s matches template trojan '%s'", key, tpl[i]);
    if (len > MAX_META_BYTES) hits += alert(path, "oversized string %s (%zu bytes)", key, len);
    return hits;
}

static int check_gap(const char *path, FILE *f, uint64_t off, uint64_t len, const char *label) {
    uint8_t buf[4096], first[1024];
    size_t fn = 0;
    uint64_t rem = len, nz = 0;
    if (fseeko(f, (off_t)off, SEEK_SET) != 0) return 0;
    while (rem > 0) {
        size_t got = fread(buf, 1, rem < sizeof(buf) ? (size_t)rem : sizeof(buf), f);
        if (!got) break;
        for (size_t i = 0; i < got; i++) {
            if (buf[i]) nz++;
            if (nz && fn < sizeof(first)) first[fn++] = buf[i];
        }
        rem -= got;
    }
    if (!nz) return 0;
    const char *m = magic_name(first, fn);
    return alert(path, "%s has %" PRIu64 " non-zero bytes at 0x%" PRIx64 "%s%s%s",
                 label, nz, off, m ? " (" : "", m ? m : "", m ? ")" : "");
}

static int scan_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    if (fseeko(f, 0, SEEK_END) != 0) { perror(path); fclose(f); return -1; }
    off_t fsz_off = ftello(f);
    if (fsz_off < 0) { perror(path); fclose(f); return -1; }
    uint64_t fsz = (uint64_t)fsz_off;
    rewind(f);

    struct gguf_init_params p = { .no_alloc = true, .ctx = NULL };
    struct gguf_context *ctx = gguf_init_from_file_ptr(f, p);
    if (!ctx) { alert(path, "malformed or invalid GGUF"); fclose(f); return 1; }

    int alerts = 0;
    uint64_t align = gguf_get_alignment(ctx);
    if (align > MAX_ALIGN) alerts += alert(path, "abnormal alignment (%" PRIu64 " bytes)", align);

    for (int64_t i = 0, n_kv = gguf_get_n_kv(ctx); i < n_kv; i++) {
        const char *k = gguf_get_key(ctx, i);
        enum gguf_type t = gguf_get_kv_type(ctx, i);
        if (t == GGUF_TYPE_STRING) {
            alerts += scan_str(path, k, gguf_get_val_str(ctx, i));
        } else if (t == GGUF_TYPE_ARRAY) {
            enum gguf_type at = gguf_get_arr_type(ctx, i);
            size_t n = gguf_get_arr_n(ctx, i);
            int vocab = is_vocab_key(k);
            if (at == GGUF_TYPE_STRING) {
                for (size_t j = 0; j < n; j++) {
                    const char *s = gguf_get_arr_str(ctx, i, j);
                    if (!vocab) alerts += scan_str(path, k, s);
                    else if (strlen(s) > MAX_TOKEN_LEN)
                        alerts += alert(path, "oversized token %s[%zu] (%zu bytes)", k, j, strlen(s));
                }
            } else {
                size_t es = elem_size(at), nb = (es && n <= SIZE_MAX / es) ? n * es : 0;
                const uint8_t *raw = (const uint8_t *)gguf_get_arr_data(ctx, i);
                if (!vocab && nb > MAX_META_BYTES)
                    alerts += alert(path, "oversized array %s (%zu bytes)", k, nb);
                const char *m = (raw && nb > 0) ? magic_name(raw, nb) : NULL;
                if (m) alerts += alert(path, "embedded %s in %s", m, k);
            }
        }
    }

    uint64_t data_off = gguf_get_data_offset(ctx), raw_end = data_off;
    int overflow = 0;
    for (int64_t i = 0, nt = gguf_get_n_tensors(ctx); i < nt; i++) {
        uint64_t off = gguf_get_tensor_offset(ctx, i), sz = gguf_get_tensor_size(ctx, i);
        if (off > UINT64_MAX - data_off || sz > UINT64_MAX - data_off - off) { overflow = 1; break; }
        uint64_t end = data_off + off + sz;
        if (end > raw_end) raw_end = end;
        if (i + 1 < nt) {
            uint64_t noff = gguf_get_tensor_offset(ctx, i + 1);
            if (noff <= UINT64_MAX - data_off && data_off + noff > end && data_off + noff <= fsz)
                alerts += check_gap(path, f, end, data_off + noff - end, "inter-tensor padding");
        }
    }
    uint64_t pad_end = (raw_end <= UINT64_MAX - (align - 1))
                       ? (raw_end + align - 1) & ~(align - 1) : raw_end;

    if (overflow || fsz < raw_end) {
        alerts += alert(path, "truncated tensor data (%" PRIu64 " < %" PRIu64 ")", fsz, raw_end);
    } else if (fsz > pad_end) {
        uint8_t tail[1024];
        uint64_t pos = pad_end;
        if (raw_end < pad_end && fseeko(f, (off_t)raw_end, SEEK_SET) == 0) {
            for (uint64_t cur = raw_end; cur < pad_end && pos == pad_end; ) {
                size_t want = (pad_end - cur < sizeof(tail)) ? (size_t)(pad_end - cur) : sizeof(tail);
                size_t g = fread(tail, 1, want, f);
                if (!g) break;
                for (size_t i = 0; i < g; i++)
                    if (tail[i]) { pos = cur + i; break; }
                cur += g;
            }
        }
        size_t nr = (fseeko(f, (off_t)pos, SEEK_SET) == 0) ? fread(tail, 1, sizeof(tail), f) : 0;
        const char *m = magic_name(tail, nr);
        alerts += alert(path, "%" PRIu64 " trailing bytes at 0x%" PRIx64 "%s%s%s",
                        fsz - pos, pos, m ? " (" : "", m ? m : "", m ? ")" : "");
    } else if (fsz > raw_end) {
        alerts += check_gap(path, f, raw_end, fsz - raw_end, "final padding");
    }

    gguf_free(ctx);
    fclose(f);
    if (!alerts) printf("[OK] %s\n", path);
    return alerts > 0 ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <model.gguf> [...]\n", argv[0]); return 2; }
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        int r = scan_file(argv[i]);
        if (r < 0) rc = 2;
        else if (r > 0 && rc == 0) rc = 1;
    }
    return rc;
}
