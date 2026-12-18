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
#include <sys/stat.h>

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

static int scan_str(const char *path, const char *key, const char *val) {
    static const char *const rce[] = {
        "__class__", "__subclasses__", "__globals__", "__builtins__", "__import__",
        "__mro__", "__init__", "__base__", "__getattribute__", "__dict__",
        "os.system", "subprocess", "child_process", "self._templatereference",
        "request.application", "config.from_object", NULL
    };
    static const char *const jinja_sub[] = { "\\x5f\\x5f", "\\u005f", "\\137", "chr(95)", NULL };
    static const char *const jinja_word[] = { "cycler", "joiner", "lipsum", NULL };
    static const char *const tpl_sub[] = {
        "invoke-expression", "invoke-webrequest", "invoke-restmethod", "downloadstring",
        "downloadfile", "start-process", "encodedcommand", "cmd.exe", "/bin/sh",
        "/dev/tcp/", "frombase64string", "b64decode", "http://", "https://", NULL
    };
    static const char *const tpl_word[] = {
        "powershell", "pwsh", "iex", "iwr", "curl", "wget", "bash", "zsh", "chmod",
        "osascript", "mshta", "certutil", "bitsadmin", "rundll32", "regsvr32",
        "wscript", "cscript", NULL
    };
    static const char *const tpl_call[] = { "eval", "exec", NULL };
    static const char *const tpl_pair[][2] = {
        { "sh", "-c" }, { "python", "-c" }, { "python3", "-c" },
        { "node", "-e" }, { "perl", "-e" }, { "ruby", "-e" },
        { "base64", "-d" }, { "base64", "--decode" }, { "nc", "-e" }, { NULL, NULL }
    };
    int hits = 0;
    size_t len = strlen(val);
    const char *m = magic_scan((const uint8_t *)val, len);
    if (m) hits += alert(path, "%s contains %s signature", key, m);
    if (is_vocab_key(key)) return hits; /* e.g. tokenizer.huggingface.json */

    const char *st = stealth_hit(val);
    if (st) hits += alert(path, "%s contains %s", key, st);
    for (int i = 0; rce[i]; i++)
        if (has_ci(val, rce[i])) hits += alert(path, "%s matches SSTI/RCE '%s'", key, rce[i]);
    if (has_call_ci(val, "popen")) hits += alert(path, "%s matches SSTI/RCE 'popen('", key);

    int is_prompt = has_ci(key, "chat_template") || has_ci(key, "prompt_prefix");
    if (is_prompt || strstr(val, "{{") || strstr(val, "{%")) {
        for (int i = 0; jinja_sub[i]; i++)
            if (has_ci(val, jinja_sub[i])) hits += alert(path, "%s matches template trojan '%s'", key, jinja_sub[i]);
        for (int i = 0; jinja_word[i]; i++)
            if (has_word_ci(val, jinja_word[i])) hits += alert(path, "%s matches template trojan '%s'", key, jinja_word[i]);
        if (has_call_ci(val, "attr"))    hits += alert(path, "%s matches template trojan 'attr('", key);
        if (has_call_ci(val, "getattr")) hits += alert(path, "%s matches template trojan 'getattr('", key);
    }
    if (is_prompt) {
        for (int i = 0; tpl_sub[i]; i++)
            if (has_ci(val, tpl_sub[i])) hits += alert(path, "%s matches template trojan '%s'", key, tpl_sub[i]);
        for (int i = 0; tpl_word[i]; i++)
            if (has_word_ci(val, tpl_word[i])) hits += alert(path, "%s matches template trojan '%s'", key, tpl_word[i]);
        for (int i = 0; tpl_call[i]; i++)
            if (has_call_ci(val, tpl_call[i])) hits += alert(path, "%s matches template trojan '%s('", key, tpl_call[i]);
        for (int i = 0; tpl_pair[i][0]; i++)
            if (has_pair_ci(val, tpl_pair[i][0], tpl_pair[i][1]))
                hits += alert(path, "%s matches template trojan '%s %s'", key, tpl_pair[i][0], tpl_pair[i][1]);
    }
    if (len > MAX_META_BYTES) hits += alert(path, "oversized string %s (%zu bytes)", key, len);
    return hits;
}

static int check_gap(const char *path, FILE *f, uint64_t off, uint64_t len, const char *label) {
    uint8_t buf[4096], first[2048];
    size_t fn = 0;
    uint64_t rem = len, nz = 0;
    if (off > (uint64_t)INT64_MAX || fseeko(f, (off_t)off, SEEK_SET) != 0)
        return alert(path, "seek failed for %s at 0x%" PRIx64, label, off);
    while (rem > 0) {
        size_t want = rem < sizeof(buf) ? (size_t)rem : sizeof(buf);
        size_t got = fread(buf, 1, want, f);
        if (got != want) return alert(path, "read error in %s at 0x%" PRIx64, label, off);
        for (size_t i = 0; i < got; i++) {
            if (buf[i]) nz++;
            if (nz && fn < sizeof(first)) first[fn++] = buf[i];
        }
        rem -= got;
    }
    if (!nz) return 0;
    const char *m = magic_scan(first, fn);
    return alert(path, "%s has %" PRIu64 " non-zero bytes at 0x%" PRIx64 "%s%s%s",
                 label, nz, off, m ? " (" : "", m ? m : "", m ? ")" : "");
}

static int scan_nul_tail(const char *path, FILE *f, const char *k, uint64_t vlen, size_t clen, uint64_t fsz) {
    static char tmp[MAX_META_BYTES + 1];
    int alerts = 0;
    size_t rd = vlen < MAX_META_BYTES ? (size_t)vlen : MAX_META_BYTES;
    if (fread(tmp, 1, rd, f) != rd) return alert(path, "read error in %s", k);
    /* Check binary magic on raw unmodified bytes BEFORE sanitizing NULs for text scan */
    const char *m = magic_scan((const uint8_t *)tmp, rd);
    if (m) alerts += alert(path, "%s contains %s signature", k, m);
    if (!is_vocab_key(k) && vlen > MAX_META_BYTES && clen <= MAX_META_BYTES)
        alerts += alert(path, "oversized string %s (%" PRIu64 " bytes)", k, vlen);
    for (size_t b = 0; b < rd; b++) if (!tmp[b]) tmp[b] = ' ';
    tmp[rd] = '\0';
    if (clen + 1 < rd) alerts += scan_str(path, k, tmp + clen + 1);
    if (vlen > rd) {
        uint64_t skip = vlen - rd;
        if (skip > fsz || fseeko(f, (off_t)skip, SEEK_CUR) != 0)
            return alerts + alert(path, "seek error in %s", k);
    }
    return alerts;
}

/* Walk serialized GGUF v2/v3 metadata to catch embedded NULs and find exact meta_end. */
static int audit_raw_meta(const char *path, FILE *f, const struct gguf_context *ctx,
                          uint64_t fsz, uint64_t *meta_end) {
    int alerts = 0;
    if (fseeko(f, 24, SEEK_SET) != 0) return alert(path, "failed to seek GGUF metadata");

    for (int64_t i = 0, n_kv = gguf_get_n_kv(ctx); i < n_kv; i++) {
        uint64_t klen = 0, vlen = 0, an = 0;
        uint32_t type = 0, atype = 0;
        const char *k = gguf_get_key(ctx, i);
        int vocab = is_vocab_key(k);
        if (fread(&klen, 8, 1, f) != 1 || klen > fsz || fseeko(f, (off_t)klen, SEEK_CUR) != 0 ||
            fread(&type, 4, 1, f) != 1)
            return alerts + alert(path, "truncated raw KV header at %s", k);

        if (type == GGUF_TYPE_STRING) {
            if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz)
                return alerts + alert(path, "truncated string %s", k);
            size_t clen = strlen(gguf_get_val_str(ctx, i));
            if (vlen != clen) {
                alerts += alert(path, "embedded NUL byte in %s (%" PRIu64 " bytes, C-len %zu)", k, vlen, clen);
                alerts += scan_nul_tail(path, f, k, vlen, clen, fsz);
            } else if (fseeko(f, (off_t)vlen, SEEK_CUR) != 0) {
                return alerts + alert(path, "seek error in %s", k);
            }
        } else if (type == GGUF_TYPE_ARRAY) {
            if (fread(&atype, 4, 1, f) != 1 || fread(&an, 8, 1, f) != 1)
                return alerts + alert(path, "truncated array header at %s", k);
            if (atype == GGUF_TYPE_STRING) {
                for (uint64_t j = 0; j < an; j++) {
                    if (fread(&vlen, 8, 1, f) != 1 || vlen > fsz)
                        return alerts + alert(path, "truncated string array %s", k);
                    size_t clen = strlen(gguf_get_arr_str(ctx, i, (size_t)j));
                    if (vlen != clen && (!vocab || vlen > 1)) {
                        alerts += alert(path, "embedded NUL byte in %s[%" PRIu64 "] (%" PRIu64 " bytes)", k, j, vlen);
                        if (!vocab) { alerts += scan_nul_tail(path, f, k, vlen, clen, fsz); continue; }
                    }
                    if (fseeko(f, (off_t)vlen, SEEK_CUR) != 0)
                        return alerts + alert(path, "seek error in %s", k);
                }
            } else {
                size_t es = elem_size((enum gguf_type)atype);
                if (!es || an > fsz / es || fseeko(f, (off_t)(an * es), SEEK_CUR) != 0)
                    return alerts + alert(path, "seek error in array %s", k);
            }
        } else {
            size_t es = elem_size((enum gguf_type)type);
            if (!es || fseeko(f, (off_t)es, SEEK_CUR) != 0)
                return alerts + alert(path, "seek error in scalar %s", k);
        }
    }

    for (int64_t i = 0, nt = gguf_get_n_tensors(ctx); i < nt; i++) {
        uint64_t nlen = 0;
        uint32_t ndims = 0;
        if (fread(&nlen, 8, 1, f) != 1 || nlen > fsz || fseeko(f, (off_t)nlen, SEEK_CUR) != 0 ||
            fread(&ndims, 4, 1, f) != 1 || ndims > GGML_MAX_DIMS ||
            fseeko(f, (off_t)((uint64_t)ndims * 8u + 12u), SEEK_CUR) != 0)
            return alerts + alert(path, "truncated tensor table at %" PRId64, i);
    }

    off_t pos = ftello(f);
    if (pos < 0) return alerts + alert(path, "ftello failed after metadata");
    *meta_end = (uint64_t)pos;
    return alerts;
}

static int scan_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    struct stat st;
    if (fstat(fileno(f), &st) != 0) { perror(path); fclose(f); return -1; }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        fprintf(stderr, "%s: not a regular file\n", path);
        fclose(f);
        return -1;
    }
    uint64_t fsz = (uint64_t)st.st_size;

    struct gguf_init_params p = { .no_alloc = true, .ctx = NULL };
    struct gguf_context *ctx = gguf_init_from_file_ptr(f, p);
    if (!ctx) { alert(path, "malformed or invalid GGUF"); fclose(f); return 1; }

    int alerts = 0;
    uint64_t align = gguf_get_alignment(ctx);
    if (align == 0 || (align & (align - 1)) != 0 || align > MAX_ALIGN)
        alerts += alert(path, "abnormal alignment (%" PRIu64 " bytes)", align);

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
                uint64_t total_len = 0;
                for (size_t j = 0; j < n; j++) {
                    const char *s = gguf_get_arr_str(ctx, i, j);
                    size_t sl = strlen(s);
                    total_len += sl;
                    if (!vocab) alerts += scan_str(path, k, s);
                    else if (sl > MAX_TOKEN_LEN)
                        alerts += alert(path, "oversized token %s[%zu] (%zu bytes)", k, j, sl);
                }
                if (!vocab && total_len > MAX_META_BYTES)
                    alerts += alert(path, "oversized string array %s (%" PRIu64 " bytes)", k, total_len);
            } else {
                size_t es = elem_size(at);
                if (!es || n > SIZE_MAX / es) {
                    alerts += alert(path, "invalid/overflow array %s", k);
                } else {
                    size_t nb = n * es;
                    const uint8_t *raw = (const uint8_t *)gguf_get_arr_data(ctx, i);
                    if (!vocab && nb > MAX_META_BYTES)
                        alerts += alert(path, "oversized array %s (%zu bytes)", k, nb);
                    const char *m = (raw && nb > 0) ? magic_scan(raw, nb) : NULL;
                    if (m) alerts += alert(path, "embedded %s in %s", m, k);
                }
            }
        }
    }

    uint64_t data_off = gguf_get_data_offset(ctx), meta_end = data_off;
    alerts += audit_raw_meta(path, f, ctx, fsz, &meta_end);
    if (data_off > meta_end && data_off <= fsz)
        alerts += check_gap(path, f, meta_end, data_off - meta_end, "header padding");

    uint64_t raw_end = data_off;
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
    uint64_t pad_end = (align > 0 && raw_end <= UINT64_MAX - (align - 1))
                       ? (raw_end + align - 1) & ~(align - 1) : raw_end;

    if (overflow || fsz < raw_end) {
        alerts += alert(path, "truncated tensor data (%" PRIu64 " < %" PRIu64 ")", fsz, raw_end);
    } else if (fsz > pad_end) {
        uint8_t tail[2048];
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
